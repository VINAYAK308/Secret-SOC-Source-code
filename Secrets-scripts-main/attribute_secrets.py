#!/usr/bin/env python3
"""
attribute_secrets.py
--------------------
Adds commit-author attribution to each secret finding using `git blame` and
`git show`, so security alerts can name the developer who introduced the
credential.

Pipeline position (after validate_findings.py):

    secret-scan.sh -> normalize_secrets.py -> code_graph.py
                   -> validate_findings.py -> attribute_secrets.py

Usage:
    python3 attribute_secrets.py <findings.json> <repo_path> \\
        [--enriched-json enriched-findings.json] \\
        [--output attributed-findings.json] \\
        [--blame-json blame.json] \\
        [--alert-json alert.json] \\
        [--alert-md alert.md] \\
        [--filter-verdict VALID_CANDIDATE,LOW_CONFIDENCE] \\
        [--severity-min 1]
"""

import argparse
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from validation_thresholds import get_confidence_min, get_severity_min
# ---------------------------- IO ----------------------------

def load_json(path):
    with open(path, "r") as f:
        return json.load(f)


def save_json(path, data):
    with open(path, "w") as f:
        json.dump(data, f, indent=2)


# ---------------------------- git ---------------------------

def run_git(repo_path, args, timeout=30):
    """Run `git -C repo_path <args>` and return (stdout, stderr, returncode)."""
    try:
        proc = subprocess.run(
            ["git", "-C", repo_path] + args,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired as e:
        return "", f"timeout: {e}", 124
    except FileNotFoundError as e:
        return "", f"git not found: {e}", 127


def parse_blame_porcelain(output):
    """
    Parse `git blame --porcelain -L l,l <file>` output. Returns a dict with:
        commit, author, author_mail, author_time, author_time_iso, author_tz,
        committer, committer_mail, committer_time, committer_time_iso,
        committer_tz, summary, previous
    """
    if not output:
        return None
    lines = output.splitlines()
    if not lines:
        return None

    info = {}
    head = lines[0].split()
    if head:
        info["commit"] = head[0]

    for line in lines[1:]:
        if line.startswith("\t"):
            break
        key, _, val = line.partition(" ")
        if key == "author":
            info["author"] = val
        elif key == "author-mail":
            info["author_mail"] = val.strip("<>")
        elif key == "author-time":
            try:
                info["author_time"] = int(val)
                info["author_time_iso"] = datetime.fromtimestamp(
                    int(val), tz=timezone.utc
                ).isoformat()
            except ValueError:
                pass
        elif key == "author-tz":
            info["author_tz"] = val
        elif key == "committer":
            info["committer"] = val
        elif key == "committer-mail":
            info["committer_mail"] = val.strip("<>")
        elif key == "committer-time":
            try:
                info["committer_time"] = int(val)
                info["committer_time_iso"] = datetime.fromtimestamp(
                    int(val), tz=timezone.utc
                ).isoformat()
            except ValueError:
                pass
        elif key == "committer-tz":
            info["committer_tz"] = val
        elif key == "summary":
            info["summary"] = val
        elif key == "previous":
            info["previous"] = val
    return info


def get_commit_details(repo_path, commit):
    """Return the commit's full metadata via `git show --no-patch`."""
    fmt = "%H%n%an%n%ae%n%aI%n%cn%n%ce%n%cI%n%s%n%b"
    out, err, rc = run_git(
        repo_path,
        ["show", "--no-patch", f"--pretty=format:{fmt}", commit],
    )
    if rc != 0:
        return {"error": (err or "").strip() or f"git show failed (rc={rc})"}
    parts = out.split("\n", 8)
    if len(parts) < 8:
        return {"raw": out}
    return {
        "commit": parts[0],
        "author_name": parts[1],
        "author_email": parts[2],
        "author_date": parts[3],
        "committer_name": parts[4],
        "committer_email": parts[5],
        "committer_date": parts[6],
        "subject": parts[7],
        "body": parts[8] if len(parts) > 8 else "",
    }


# -------------------- finding extraction --------------------

def normalize_path(file_path, repo_path):
    if not file_path:
        return None
    p = Path(file_path)
    repo = Path(repo_path).resolve()
    try:
        if p.is_absolute():
            return str(p.resolve().relative_to(repo))
    except ValueError:
        pass
    return str(p)


def extract_finding_location(item):
    if not isinstance(item, dict):
        return None, None
    file_path = (
        item.get("file")
        or item.get("file_path")
        or item.get("path")
        or item.get("File")
    )
    line = (
        item.get("line")
        or item.get("line_number")
        or item.get("lineno")
        or item.get("StartLine")
        or item.get("Line")
    )
    loc = item.get("location") or {}
    if isinstance(loc, dict):
        file_path = file_path or loc.get("file") or loc.get("path")
        line = line or loc.get("line") or loc.get("line_number")
    try:
        line = int(line) if line is not None else None
    except (ValueError, TypeError):
        line = None
    return file_path, line


# -------------------- attribution core ----------------------

def attribute_finding(repo_path, item):
    file_path, line = extract_finding_location(item)
    if not file_path or not line:
        return {"ok": False, "error": "Missing file path or line number",
                "file": file_path, "line": line}

    rel_path = normalize_path(file_path, repo_path)
    out, err, rc = run_git(
        repo_path,
        ["blame", "--porcelain", "-L", f"{line},{line}", "--", rel_path],
    )
    if rc != 0:
        return {"ok": False,
                "error": (err or "").strip() or f"git blame failed (rc={rc})",
                "file": rel_path, "line": line}

    blame = parse_blame_porcelain(out)
    if not blame or not blame.get("commit"):
        return {"ok": False, "error": "Could not parse git blame output",
                "file": rel_path, "line": line}

    commit = blame["commit"]
    if set(commit) == {"0"}:
        return {"ok": False,
                "error": "Line is uncommitted (working tree change)",
                "file": rel_path, "line": line}

    details = get_commit_details(repo_path, commit)

    def _is_unknown(v):
        return isinstance(v, str) and v.strip().lower() == "unknown"

    def _scrub(d):
        if not isinstance(d, dict):
            return d
        return {k: v for k, v in d.items() if not _is_unknown(v)}

    result = {
        "ok": True,
        "file": rel_path,
        "line": line,
        "commit": commit,
        "author_name": blame.get("author") or details.get("author_name"),
        "author_email": blame.get("author_mail") or details.get("author_email"),
        "author_date": blame.get("author_time_iso") or details.get("author_date"),
        "committer_name": blame.get("committer") or details.get("committer_name"),
        "committer_email": blame.get("committer_mail") or details.get("committer_email"),
        "committer_date": blame.get("committer_time_iso") or details.get("committer_date"),
        "subject": blame.get("summary") or details.get("subject"),
        "blame": _scrub(blame),
        "commit_details": _scrub(details),
    }
    return {k: v for k, v in result.items() if not _is_unknown(v)}


# -------------------- filtering -----------------------------

def should_include(item, allowed_verdicts, severity_min, confidence_min):
    if not isinstance(item, dict):
        return False
    v = item.get("validation") or {}
    verdict = v.get("verdict") or v.get("verdict_legacy") or "LOW_CONFIDENCE"
    try:
        risk = int(v.get("risk_score", 0) or 0)
    except (ValueError, TypeError):
        risk = 0
    try:
        confidence = float(v.get("confidence", 0) or 0)
    except (ValueError, TypeError):
        confidence = 0.0
    if allowed_verdicts and verdict not in allowed_verdicts:
        return False
    if severity_min and risk < severity_min:
        return False
    if confidence_min > 0 and confidence < confidence_min:
        return False
    return True


# -------------------- output writers ------------------------

def write_enriched_json(path, container, attributed):
    """
    Preserve the validated-findings.json shape and append blame fields per
    finding:
        commit, author_name, author_email, author_date,
        committer_name, committer_email, committer_date

    Stripped from output:
      - `context` (verbose code-graph defined_in/used_in blob)
      - `subject` (commit subject)

    On blame failure, an `attribution_error` field is added instead.
    """
    SKIP_INPUT_KEYS = ("attribution", "context")
    COPY_ATTR_KEYS = (
        "commit",
        "author_name", "author_email", "author_date",
        "committer_name", "committer_email", "committer_date",
    )

    enriched = []
    for item in attributed:
        attr = (item or {}).get("attribution") or {}
        clean = {k: v for k, v in item.items() if k not in SKIP_INPUT_KEYS}
        if attr.get("ok"):
            for key in COPY_ATTR_KEYS:
                val = attr.get(key)
                if val is not None and val != "":
                    clean[key] = val
        else:
            clean["attribution_error"] = attr.get("error")
        enriched.append(clean)

    out = {k: v for k, v in container.items()
           if k not in ("attributed", "attribution_summary")}
    out["results"] = enriched
    save_json(path, out)


def write_blame_json(path, attributed):
    rows = []
    for item in attributed:
        attr = item.get("attribution") or {}
        secret = item.get("secret") or item.get("Secret") or ""
        secret_preview = (secret[:30] + "...") if len(secret) > 30 else secret
        row = {"file": attr.get("file"), "line": attr.get("line"),
               "secret_preview": secret_preview}
        if attr.get("ok"):
            for k in ("commit", "author_name", "author_email", "author_date",
                      "committer_name", "committer_email", "committer_date",
                      "subject"):
                v = attr.get(k)
                if v:
                    row[k] = v
        else:
            row["error"] = attr.get("error")
        rows.append(row)
    save_json(path, rows)


def build_alert_payload(attributed):
    findings_out, by_author, failed = [], {}, []
    for item in attributed:
        attr = item.get("attribution") or {}
        v = item.get("validation") or {}
        secret = item.get("secret") or item.get("Secret") or ""
        secret_preview = (secret[:30] + "...") if len(secret) > 30 else secret
        entry = {
            "file": attr.get("file"), "line": attr.get("line"),
            "secret_preview": secret_preview,
            "verdict": v.get("verdict"), "verdict_legacy": v.get("verdict_legacy"),
            "risk_score": v.get("risk_score"),
            "is_likely_active": v.get("is_likely_active"),
            "secret_kind": v.get("secret_kind"),
            "reasoning": v.get("reasoning"),
        }
        if attr.get("ok"):
            entry["attribution"] = {
                k: attr.get(k)
                for k in ("commit", "author_name", "author_email", "author_date",
                          "committer_name", "committer_email", "committer_date",
                          "subject")
                if attr.get(k)
            }
            key = attr.get("author_email") or attr.get("author_name") or "unknown"
            bucket = by_author.setdefault(key, {
                "author_name": attr.get("author_name"),
                "author_email": attr.get("author_email"),
                "secret_count": 0, "max_risk_score": 0,
                "files": set(), "commits": set(),
            })
            bucket["secret_count"] += 1
            try:
                rs = int(v.get("risk_score") or 0)
            except (ValueError, TypeError):
                rs = 0
            if rs > bucket["max_risk_score"]:
                bucket["max_risk_score"] = rs
            if attr.get("file"):
                bucket["files"].add(attr["file"])
            if attr.get("commit"):
                bucket["commits"].add(attr["commit"])
        else:
            entry["attribution_error"] = attr.get("error")
            failed.append(entry)
        findings_out.append(entry)

    summary_by_author = []
    for bucket in by_author.values():
        bucket["files"] = sorted(bucket["files"])
        bucket["commits"] = sorted(bucket["commits"])
        summary_by_author.append(bucket)
    summary_by_author.sort(key=lambda b: (-b["secret_count"], -b["max_risk_score"]))

    return {
        "alert": "secret_disclosure",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "totals": {
            "findings": len(findings_out),
            "attributed": len(findings_out) - len(failed),
            "attribution_failures": len(failed),
            "unique_authors": len(summary_by_author),
        },
        "summary_by_author": summary_by_author,
        "findings": findings_out,
    }


def write_alert_json(path, attributed):
    save_json(path, build_alert_payload(attributed))


def write_alert_markdown(path, attributed):
    out = []
    out.append("# Secret Disclosure Alert")
    out.append("")
    out.append(f"- Generated: {datetime.now(timezone.utc).isoformat()}")
    out.append(f"- Findings with attribution: {len(attributed)}")
    out.append("")
    by_author = {}
    for item in attributed:
        attr = item.get("attribution") or {}
        if not attr.get("ok"):
            continue
        key = attr.get("author_email") or attr.get("author_name") or "unknown"
        by_author.setdefault(key, []).append(item)
    out.append("## Summary by Author")
    out.append("")
    out.append("| Author | Email | # Secrets |")
    out.append("|---|---|---|")
    for _, group in sorted(by_author.items(), key=lambda kv: -len(kv[1])):
        s = group[0].get("attribution") or {}
        out.append(f"| {s.get('author_name','?')} | "
                   f"{s.get('author_email','?')} | {len(group)} |")
    out.append("")
    out.append("## Findings")
    out.append("")
    for i, item in enumerate(attributed, start=1):
        attr = item.get("attribution") or {}
        v = item.get("validation") or {}
        secret = item.get("secret") or item.get("Secret") or ""
        sp = (secret[:30] + "...") if len(secret) > 30 else secret
        out.append(f"### {i}. {attr.get('file','?')}:{attr.get('line','?')}")
        out.append("")
        out.append(f"- Verdict: `{v.get('verdict','?')}`  "
                   f"Risk: `{v.get('risk_score','?')}`  "
                   f"Active: `{v.get('is_likely_active','?')}`")
        out.append(f"- Secret kind: `{v.get('secret_kind','?')}`")
        out.append(f"- Secret (truncated): `{sp}`")
        if attr.get("ok"):
            out.append(f"- Author: {attr.get('author_name','?')} "
                       f"<{attr.get('author_email','?')}>")
            out.append(f"- Commit: `{attr.get('commit','?')}`")
            out.append(f"- Date: {attr.get('author_date','?')}")
        else:
            out.append(f"- Attribution failed: {attr.get('error','?')}")
        out.append("")
    Path(path).write_text("\n".join(out))


# -------------------- main ----------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Attribute secret findings to commit authors via git blame."
    )
    parser.add_argument("findings",
        help="Path to validated-findings.json "
             "(or final-analysis.json / normalized-secrets.json)")
    parser.add_argument("repo_path", help="Path to the cloned repository")
    parser.add_argument("--output", default=None,
        help="Full audit JSON (attributed-findings.json) with raw blame/commit_details "
             "blocks. Omit if you only need --enriched-json.")
    parser.add_argument("--enriched-json", default=None,
        help="validated-findings.json shape with blame fields appended per finding "
             "(commit, author_name, author_email, author_date, committer_name, "
             "committer_email, committer_date). Strips `context` and `subject`.")
    parser.add_argument("--blame-json", default=None,
        help="Minimal flat JSON: [{file,line,commit,author_email,...}, ...]")
    parser.add_argument("--alert-json", default=None,
        help="Compact JSON alert with per-author summary (webhook/email friendly)")
    parser.add_argument("--alert-md", default=None,
        help="Markdown alert output path")
    parser.add_argument("--filter-verdict", default="VALID_CANDIDATE,LOW_CONFIDENCE",
        help="Comma-separated verdicts to attribute. Use 'all' for everything.")
    parser.add_argument("--severity-min", type=int, default=None,
        help="Skip findings with risk_score below this value (default: SEVERITY_MIN env or 0)")
    parser.add_argument("--confidence-min", type=float, default=None,
        help="Skip findings with confidence below this value (default: CONFIDENCE_MIN env or 0)")
    args = parser.parse_args()

    severity_min = args.severity_min if args.severity_min is not None else get_severity_min()
    confidence_min = (
        args.confidence_min if args.confidence_min is not None else get_confidence_min()
    )

    if not os.path.isdir(args.repo_path):
        print(f"[!] Repo path not found: {args.repo_path}", file=sys.stderr)
        sys.exit(1)

    if args.filter_verdict.strip().lower() == "all":
        allowed_verdicts = None
    else:
        allowed_verdicts = {v.strip() for v in args.filter_verdict.split(",") if v.strip()}

    raw = load_json(args.findings)
    if isinstance(raw, dict):
        findings = raw.get("results", [])
        container = raw
    elif isinstance(raw, list):
        findings, container = raw, {"results": raw}
    else:
        print("[!] Unsupported findings format", file=sys.stderr)
        sys.exit(2)

    print(f"[*] Loaded {len(findings)} findings from {args.findings}")
    print(f"[*] Repo path: {args.repo_path}")
    print(f"[*] Filter verdict: "
          f"{sorted(allowed_verdicts) if allowed_verdicts else 'all'}  "
          f"Severity min: {severity_min}  Confidence min: {confidence_min}")

    out_check, _, _ = run_git(args.repo_path, ["rev-parse", "--is-shallow-repository"])
    if out_check.strip() == "true":
        print("[!] WARNING: repository is a shallow clone — git blame may attribute "
              "older lines to the bottom commit. Run `git fetch --unshallow`.")

    attributed, skipped, failed = [], 0, 0
    for item in findings:
        if not should_include(item, allowed_verdicts, severity_min, confidence_min):
            skipped += 1
            continue
        attribution = attribute_finding(args.repo_path, item)
        new_item = dict(item) if isinstance(item, dict) else {"raw_finding": item}
        new_item["attribution"] = attribution
        attributed.append(new_item)
        if not attribution.get("ok"):
            failed += 1

    container["attributed"] = attributed
    container["attribution_summary"] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_findings": len(findings),
        "attributed": len(attributed) - failed,
        "skipped_by_filter": skipped,
        "attribution_failures": failed,
        "filter_verdict": sorted(allowed_verdicts) if allowed_verdicts else "all",
        "severity_min": severity_min,
        "confidence_min": confidence_min,
    }

    if not any([args.output, args.enriched_json, args.blame_json,
                args.alert_json, args.alert_md]):
        print("[!] No output flag given. Pass at least one of: "
              "--output, --enriched-json, --blame-json, --alert-json, --alert-md",
              file=sys.stderr)
        sys.exit(2)

    print(f"[*] Stats -> attributed: {len(attributed) - failed}, "
          f"skipped: {skipped}, failed: {failed}")

    if args.output:
        save_json(args.output, container)
        print(f"[OK] Attributed-findings written: {args.output}")
    if args.enriched_json:
        write_enriched_json(args.enriched_json, container, attributed)
        print(f"[OK] Enriched JSON written: {args.enriched_json}")
    if args.blame_json:
        write_blame_json(args.blame_json, attributed)
        print(f"[OK] Blame JSON written: {args.blame_json}")
    if args.alert_json:
        write_alert_json(args.alert_json, attributed)
        print(f"[OK] JSON alert written: {args.alert_json}")
    if args.alert_md:
        write_alert_markdown(args.alert_md, attributed)
        print(f"[OK] Markdown alert written: {args.alert_md}")


if __name__ == "__main__":
    main()

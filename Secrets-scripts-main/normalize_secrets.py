#!/usr/bin/env python3

import json
import os
import sys


# ---------------- HELPERS ----------------

def load_json_safe(path):

    try:
        with open(path, "r") as f:
            return json.load(f)

    except Exception:
        return []


def build_full_path(file_path, repo_name):

    if not file_path:
        return None

    if file_path.startswith("/opt/repos/"):
        return file_path

    return f"/opt/repos/{repo_name}/{file_path.lstrip('/')}"


def extract_relative_path(file_path, repo_name):

    if not file_path:
        return None

    if repo_name in file_path:
        return file_path.split(repo_name, 1)[-1].lstrip("/")

    return os.path.basename(file_path)


def normalize_repo_url(repo_url):

    if not repo_url:
        return ""

    if repo_url.endswith(".git"):
        return repo_url[:-4]

    return repo_url.rstrip("/")


def github_url(repo_url, file_path, line, repo_name):

    if not file_path or not repo_url:
        return None

    relative = extract_relative_path(file_path, repo_name)

    base = normalize_repo_url(repo_url) + "/blob/main"

    if line:
        return f"{base}/{relative}#L{line}"

    return f"{base}/{relative}"


def clean_secret(secret):

    if not secret:
        return None

    secret = str(secret).strip()

    if len(secret) > 120:
        return secret[:120] + "..."

    return secret


def safe_int(val):

    try:
        return int(val)

    except Exception:
        return None


# ---------------- NORMALIZERS ----------------

def normalize_gitleaks(data, repo_name, repo_url):

    results = []

    for item in data:

        raw_file = item.get("File")
        line = safe_int(item.get("StartLine"))

        file_path = build_full_path(
            raw_file,
            repo_name
        )

        results.append({
            "tool": "gitleaks",
            "rule": item.get("RuleID"),
            "file": file_path,
            "line": line,
            "secret": clean_secret(item.get("Secret")),
            "url": github_url(
                repo_url,
                file_path,
                line,
                repo_name
            ),
        })

    return results


def normalize_trufflehog(path, repo_name, repo_url):

    results = []

    try:
        with open(path, "r") as f:

            for line_data in f:

                try:
                    obj = json.loads(line_data)

                    fs = (
                        obj.get("SourceMetadata", {})
                        .get("Data", {})
                        .get("Filesystem", {})
                    )

                    raw_file = fs.get("file")
                    line_no = safe_int(fs.get("line"))

                    file_path = build_full_path(
                        raw_file,
                        repo_name
                    )

                    results.append({
                        "tool": "trufflehog",
                        "rule": obj.get("DetectorName"),
                        "file": file_path,
                        "line": line_no,
                        "secret": clean_secret(obj.get("Raw")),
                        "url": github_url(
                            repo_url,
                            file_path,
                            line_no,
                            repo_name
                        ),
                    })

                except Exception:
                    continue

    except Exception:
        pass

    return results


def normalize_noseyparker(data, repo_name, repo_url):

    results = []

    for item in data:

        rule = item.get("rule_name")
        matches = item.get("matches", [])

        for m in matches:

            file_path = None
            line = None

            for p in m.get("provenance", []):

                if p.get("kind") == "file":

                    file_path = p.get("path")

                    line = safe_int(
                        m.get("location", {})
                        .get("source_span", {})
                        .get("start", {})
                        .get("line")
                    )

            file_path = build_full_path(
                file_path,
                repo_name
            )

            snippet = m.get("snippet", {}) or {}

            secret = snippet.get("matching")

            if not secret:
                continue

            results.append({
                "tool": "noseyparker",
                "rule": rule,
                "file": file_path,
                "line": line,
                "secret": clean_secret(secret),
                "url": github_url(
                    repo_url,
                    file_path,
                    line,
                    repo_name
                ),
            })

    return results


# ---------------- MAIN ----------------

def main(report_dir, repo_name, repo_url):

    all_results = []

    gitleaks_path = os.path.join(
        report_dir,
        "gitleaks.json"
    )

    trufflehog_path = os.path.join(
        report_dir,
        "trufflehog.json"
    )

    nosey_path = os.path.join(
        report_dir,
        "noseyparker.json"
    )

    all_results += normalize_gitleaks(
        load_json_safe(gitleaks_path),
        repo_name,
        repo_url
    )

    all_results += normalize_trufflehog(
        trufflehog_path,
        repo_name,
        repo_url
    )

    all_results += normalize_noseyparker(
        load_json_safe(nosey_path),
        repo_name,
        repo_url
    )

    # ---------------- DEDUP ----------------

    unique = []
    seen = set()

    for r in all_results:

        key = (
            r.get("tool"),
            r.get("file"),
            r.get("line"),
            r.get("secret")
        )

        if key not in seen:
            seen.add(key)
            unique.append(r)

    output_path = os.path.join(
        report_dir,
        "normalized-secrets.json"
    )

    with open(output_path, "w") as f:
        json.dump(unique, f, indent=2)

    print(f"[✔] Normalized report created: {output_path}")


# ---------------- ENTRY ----------------

if __name__ == "__main__":

    if len(sys.argv) != 4:
        print(
            "Usage: normalize_secrets.py "
            "<report_dir> <repo_name> <repo_url>"
        )
        sys.exit(1)

    main(
        sys.argv[1],
        sys.argv[2],
        sys.argv[3]
    )

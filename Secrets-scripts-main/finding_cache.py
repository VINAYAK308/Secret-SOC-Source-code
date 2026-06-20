#!/usr/bin/env python3
"""
finding_cache.py — Split normalized secrets using Tier-1 fingerprints + PostgreSQL cache.

Tier-1 fingerprint (identity):
    SHA256(repo_name | repo_relative_path | line | rule)

Run BEFORE code_graph.py in Jenkins:
    python3 finding_cache.py split <report_dir> <repo_name> <repo_path>

Then:
    python3 code_graph.py <repo_path> <report_dir> \\
        -i <report_dir>/normalized-secrets-pending.json \\
        -o <report_dir>/final-analysis-pending.json

Then:
    python3 finding_cache.py merge <report_dir>

After validate_findings.py:
    python3 finding_cache.py upsert <report_dir> <repo_name> <repo_path>

Environment (PostgreSQL, loaded from .env):
    PGHOST, PGPORT (default 5433), PGDATABASE, PGUSER, PGPASSWORD or DB_PASSWORD
    Auto-load order: --env-file, $ENV_FILE, <script_dir>/.env, /opt/scripts/.env

Schema:
    finding_cache table is defined in schema.sql (section 9).
    Apply: python3 finding_cache.py apply-schema [path/to/schema.sql]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import sys
from datetime import datetime, timezone
from typing import Any

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger(__name__)

# ── Output filenames (under report_dir) ───────────────────────────────────────

NORMALIZED_DEFAULT = "normalized-secrets.json"
PENDING_OUT = "normalized-secrets-pending.json"
CACHED_OUT = "cached-findings.json"
SUMMARY_OUT = "cache-split-summary.json"
PENDING_ANALYSIS = "final-analysis-pending.json"
MERGED_ANALYSIS = "final-analysis.json"
VALIDATED_DEFAULT = "validated-findings.json"
NEEDS_VALIDATION = "findings-needing-validation.json"


# ── Fingerprint (Tier 1) ─────────────────────────────────────────────────────

def to_relative_path(file_path: str, repo_path: str, repo_name: str) -> str:
    """Normalize absolute scanner paths to repo-relative paths."""
    if not file_path:
        return ""
    p = file_path.replace("\\", "/")
    root = os.path.normpath(repo_path).replace("\\", "/")
    if p.startswith(root + "/"):
        return p[len(root) + 1 :]
    marker = f"/{repo_name}/"
    if marker in p:
        return p.split(marker, 1)[1]
    return os.path.basename(p)


def fingerprint_tier1(repo_name: str, rel_path: str, line: int, rule: str) -> str:
    """SHA256(repo_name | rel_path | line | rule)."""
    key = f"{repo_name}|{rel_path}|{int(line)}|{rule or ''}"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def enrich_finding(
    finding: dict,
    repo_name: str,
    repo_path: str,
) -> dict | None:
    """
    Attach fingerprint + rel_path. Returns None if missing Tier-1 fields.
    """
    if not finding.get("file") or not finding.get("line") or not finding.get("rule"):
        return None
    out = dict(finding)
    rel = to_relative_path(str(out["file"]), repo_path, repo_name)
    out["rel_path"] = rel
    out["fingerprint"] = fingerprint_tier1(
        repo_name, rel, int(out["line"]), str(out.get("rule", ""))
    )
    return out


# ── JSON I/O ──────────────────────────────────────────────────────────────────

def load_json(path: str) -> Any:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def save_json(path: str, data: Any) -> None:
    d = os.path.dirname(path)
    if d:
        os.makedirs(d, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)


def load_findings_list(path: str) -> list:
    data = load_json(path)
    if isinstance(data, list):
        return data
    if isinstance(data, dict) and isinstance(data.get("results"), list):
        return data["results"]
    raise ValueError(f"{path}: expected JSON array or object with 'results' list")


# ── Environment (.env) ────────────────────────────────────────────────────────

_ENV_LOADED_FROM: str | None = None

_DB_VARS = ("PGHOST", "PGPORT", "PGDATABASE", "PGUSER", "PGPASSWORD", "DB_PASSWORD")


def load_dotenv_config(env_file: str | None = None) -> str | None:
    """
    Load PostgreSQL settings from a .env file (does not override existing env).
    Matches Jenkins: /opt/scripts/.env via load_env_exports.py / python-dotenv.
    """
    global _ENV_LOADED_FROM

    candidates: list[str] = []
    if env_file:
        candidates.append(env_file)
    env_from_os = os.getenv("ENV_FILE")
    if env_from_os:
        candidates.append(env_from_os)

    script_dir = os.path.dirname(os.path.abspath(__file__))
    candidates.extend([
        os.path.join(script_dir, ".env"),
        "/opt/scripts/.env",
    ])

    seen: set[str] = set()
    for path in candidates:
        if not path or path in seen:
            continue
        seen.add(path)
        if not os.path.isfile(path):
            continue
        try:
            from dotenv import load_dotenv
            load_dotenv(path, override=False)
            _ENV_LOADED_FROM = path
            log.info("Loaded DB settings from %s", path)
            return path
        except ImportError:
            log.warning(
                "python-dotenv not installed — using process environment only. "
                "Install: pip install python-dotenv"
            )
            return None

    log.debug("No .env file found; using process environment")
    return None


def _db_config() -> dict:
    """Read PostgreSQL connection settings after .env load."""
    password = os.getenv("PGPASSWORD") or os.getenv("DB_PASSWORD")
    return {
        "host": os.getenv("PGHOST", "localhost"),
        "port": int(os.getenv("PGPORT", "5433")),
        "dbname": os.getenv("PGDATABASE", ""),
        "user": os.getenv("PGUSER", "secretscan"),
        "password": password,
    }


def _require_db_config() -> dict:
    cfg = _db_config()
    missing = []
    if not cfg["dbname"]:
        missing.append("PGDATABASE")
    if not cfg["password"]:
        missing.append("PGPASSWORD or DB_PASSWORD")
    if missing:
        hint = f" (loaded from {_ENV_LOADED_FROM})" if _ENV_LOADED_FROM else ""
        raise RuntimeError(
            f"Missing PostgreSQL env: {', '.join(missing)}{hint}. "
            f"Set in .env or export {_DB_VARS}."
        )
    return cfg


# ── PostgreSQL ────────────────────────────────────────────────────────────────

def db_connect():
    try:
        import psycopg2
    except ImportError as e:
        raise RuntimeError(
            "psycopg2 is required for finding_cache DB operations. "
            "Install: pip install psycopg2-binary"
        ) from e

    cfg = _require_db_config()
    return psycopg2.connect(
        host=cfg["host"],
        port=cfg["port"],
        dbname=cfg["dbname"],
        user=cfg["user"],
        password=cfg["password"],
    )


def db_fetch_cached(repo_name: str, fingerprints: list[str]) -> dict[str, dict]:
    """Return {fingerprint: row_dict} for hits with non-null context_json."""
    if not fingerprints:
        return {}

    conn = db_connect()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT fingerprint, file_path, line, rule, tool,
                       context_json, validation_json, finding_json, updated_at
                FROM finding_cache
                WHERE repo_name = %s AND fingerprint = ANY(%s)
                """,
                (repo_name, fingerprints),
            )
            rows = cur.fetchall()
        out = {}
        for row in rows:
            fp = row[0]
            out[fp] = {
                "fingerprint": fp,
                "file_path": row[1],
                "line": row[2],
                "rule": row[3],
                "tool": row[4],
                "context_json": row[5],
                "validation_json": row[6],
                "finding_json": row[7],
                "updated_at": row[8].isoformat() if row[8] else None,
            }
        return out
    finally:
        conn.close()


def db_upsert_rows(repo_name: str, items: list[dict]) -> int:
    if not items:
        return 0

    from psycopg2.extras import Json

    conn = db_connect()
    try:
        with conn.cursor() as cur:
            for it in items:
                cur.execute(
                    """
                    INSERT INTO finding_cache (
                        fingerprint, repo_name, file_path, line, rule, tool,
                        context_json, validation_json, finding_json, updated_at
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (repo_name, fingerprint) DO UPDATE SET
                        file_path = EXCLUDED.file_path,
                        line = EXCLUDED.line,
                        rule = EXCLUDED.rule,
                        tool = EXCLUDED.tool,
                        context_json = COALESCE(EXCLUDED.context_json, finding_cache.context_json),
                        validation_json = COALESCE(EXCLUDED.validation_json, finding_cache.validation_json),
                        finding_json = COALESCE(EXCLUDED.finding_json, finding_cache.finding_json),
                        updated_at = EXCLUDED.updated_at
                    """,
                    (
                        it["fingerprint"],
                        repo_name,
                        it["rel_path"],
                        int(it["line"]),
                        it.get("rule", ""),
                        it.get("tool"),
                        Json(it.get("context")) if it.get("context") is not None else None,
                        Json(it.get("validation")) if it.get("validation") is not None else None,
                        Json(it),
                        datetime.now(timezone.utc),
                    ),
                )
        conn.commit()
        return len(items)
    finally:
        conn.close()


# ── Commands ──────────────────────────────────────────────────────────────────

def cmd_split(report_dir: str, repo_name: str, repo_path: str, use_db: bool) -> int:
    """
    Read normalized-secrets.json; write pending (cache miss) + cached (cache hit).
    """
    src = os.path.join(report_dir, NORMALIZED_DEFAULT)
    if not os.path.isfile(src):
        log.error("Missing %s", src)
        return 1

    raw = load_findings_list(src)
    pending: list[dict] = []
    cached: list[dict] = []
    skipped = 0
    fps: list[str] = []
    enriched_map: dict[str, dict] = {}

    for item in raw:
        e = enrich_finding(item, repo_name, repo_path)
        if e is None:
            skipped += 1
            pending.append(dict(item))
            continue
        fps.append(e["fingerprint"])
        enriched_map[e["fingerprint"]] = e

    db_hits: dict[str, dict] = {}
    if use_db and fps:
        try:
            db_hits = db_fetch_cached(repo_name, list(set(fps)))
            log.info("DB cache lookup: %d fingerprints, %d hits", len(set(fps)), len(db_hits))
        except Exception as exc:
            log.warning("DB unavailable (%s) — treating all as pending", exc)
            db_hits = {}

    for fp, e in enriched_map.items():
        base = {k: v for k, v in e.items() if k not in ("rel_path",)}
        row = db_hits.get(fp)
        if row and row.get("context_json"):
            hit = dict(base)
            hit["cache_hit"] = True
            hit["context"] = row["context_json"]
            if row.get("validation_json"):
                hit["validation"] = row["validation_json"]
            hit["cached_at"] = row.get("updated_at")
            cached.append(hit)
        else:
            miss = dict(base)
            miss["cache_hit"] = False
            pending.append(miss)

    # Include skipped (no fingerprint fields) in pending
    pending_path = os.path.join(report_dir, PENDING_OUT)
    cached_path = os.path.join(report_dir, CACHED_OUT)
    summary_path = os.path.join(report_dir, SUMMARY_OUT)

    save_json(pending_path, pending)
    save_json(cached_path, cached)
    save_json(
        summary_path,
        {
            "repo_name": repo_name,
            "repo_path": repo_path,
            "tier": 1,
            "fingerprint_fields": ["repo_name", "rel_path", "line", "rule"],
            "total_input": len(raw),
            "pending": len(pending),
            "cached": len(cached),
            "skipped_no_tier1_fields": skipped,
            "db_enabled": use_db,
            "generated_at": datetime.now(timezone.utc).isoformat(),
        },
    )

    log.info(
        "Split complete — pending:%d cached:%d skipped:%d",
        len(pending),
        len(cached),
        skipped,
    )
    log.info("  → %s", pending_path)
    log.info("  → %s", cached_path)
    return 0


def cmd_merge(report_dir: str, export_needs_validation: bool) -> int:
    """Merge cached-findings.json + final-analysis-pending.json → final-analysis.json."""
    cached_path = os.path.join(report_dir, CACHED_OUT)
    pending_path = os.path.join(report_dir, PENDING_ANALYSIS)
    out_path = os.path.join(report_dir, MERGED_ANALYSIS)

    cached: list[dict] = []
    if os.path.isfile(cached_path):
        cached = load_findings_list(cached_path)

    pending_analysis: list[dict] = []
    if os.path.isfile(pending_path):
        pending_analysis = load_findings_list(pending_path)

    merged = cached + pending_analysis
    save_json(out_path, merged)

    if export_needs_validation:
        need = [
            f
            for f in merged
            if not (
                isinstance(f.get("validation"), dict)
                and f.get("validation", {}).get("ok") is True
            )
        ]
        nv_path = os.path.join(report_dir, NEEDS_VALIDATION)
        save_json(nv_path, need)
        log.info("Findings needing validation: %d → %s", len(need), nv_path)

    log.info("Merged %d findings → %s", len(merged), out_path)
    return 0


def cmd_upsert(report_dir: str, repo_name: str, repo_path: str) -> int:
    """
    Store context + validation in finding_cache after a full pipeline pass.
    Prefers validated-findings.json; falls back to final-analysis.json.
    """
    validated_path = os.path.join(report_dir, VALIDATED_DEFAULT)
    analysis_path = os.path.join(report_dir, MERGED_ANALYSIS)

    if os.path.isfile(validated_path):
        findings = load_findings_list(validated_path)
        log.info("Upsert source: %s", validated_path)
    elif os.path.isfile(analysis_path):
        findings = load_findings_list(analysis_path)
        log.info("Upsert source: %s (no validation)", analysis_path)
    else:
        log.error("Neither %s nor %s found", validated_path, analysis_path)
        return 1

    rows: list[dict] = []
    for item in findings:
        e = enrich_finding(item, repo_name, repo_path)
        if e is None:
            continue
        if not item.get("context"):
            continue
        e["context"] = item.get("context")
        e["validation"] = item.get("validation")
        e["line"] = item.get("line")
        e["rule"] = item.get("rule")
        e["tool"] = item.get("tool")
        rows.append(e)

    try:
        n = db_upsert_rows(repo_name, rows)
        log.info("Upserted %d rows into finding_cache for repo=%s", n, repo_name)
    except Exception as exc:
        log.error("Upsert failed: %s", exc)
        return 1
    return 0


def cmd_apply_schema(schema_path: str) -> int:
    try:
        conn = db_connect()
        with open(schema_path, "r", encoding="utf-8") as fh:
            sql = fh.read()
        with conn.cursor() as cur:
            cur.execute(sql)
        conn.commit()
        conn.close()
        log.info("Schema applied from %s", schema_path)
        return 0
    except Exception as exc:
        log.error("Schema apply failed: %s", exc)
        return 1


# ── CLI ───────────────────────────────────────────────────────────────────────

def main() -> int:
    parser = argparse.ArgumentParser(
        description="Tier-1 finding fingerprint cache (PostgreSQL) for code_graph / validation reuse.",
    )
    parser.add_argument(
        "--env-file",
        default=None,
        metavar="PATH",
        help="Path to .env with PGHOST, PGPORT, PGDATABASE, PGUSER, PGPASSWORD (default: script .env or /opt/scripts/.env)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_split = sub.add_parser(
        "split",
        help="Split normalized-secrets.json into pending vs DB-cached findings",
    )
    p_split.add_argument("report_dir", help="Report directory (contains normalized-secrets.json)")
    p_split.add_argument("repo_name", help="Repository name (Jenkins REPO_NAME)")
    p_split.add_argument("repo_path", help="Cloned repo root (e.g. /opt/repos/$REPO_NAME)")
    p_split.add_argument(
        "--no-db",
        action="store_true",
        help="Skip DB lookup (all findings go to pending)",
    )

    p_merge = sub.add_parser(
        "merge",
        help="Merge cached-findings.json + final-analysis-pending.json → final-analysis.json",
    )
    p_merge.add_argument("report_dir")
    p_merge.add_argument(
        "--export-needs-validation",
        action="store_true",
        help="Also write findings-needing-validation.json (skip Groq for cache hits)",
    )

    p_upsert = sub.add_parser(
        "upsert",
        help="Persist context/validation to finding_cache after validate step",
    )
    p_upsert.add_argument("report_dir")
    p_upsert.add_argument("repo_name")
    p_upsert.add_argument("repo_path")

    p_schema = sub.add_parser("apply-schema", help="Create finding_cache table")
    p_schema.add_argument(
        "schema_file",
        nargs="?",
        default=os.path.join(os.path.dirname(__file__), "schema.sql"),
        help="SQL schema file (default: schema.sql in script directory)",
    )

    args = parser.parse_args()

    needs_db = args.command in ("split", "upsert", "apply-schema")
    if needs_db and not getattr(args, "no_db", False):
        load_dotenv_config(args.env_file)

    if args.command == "split":
        return cmd_split(args.report_dir, args.repo_name, args.repo_path, use_db=not args.no_db)
    if args.command == "merge":
        return cmd_merge(args.report_dir, args.export_needs_validation)
    if args.command == "upsert":
        return cmd_upsert(args.report_dir, args.repo_name, args.repo_path)
    if args.command == "apply-schema":
        return cmd_apply_schema(args.schema_file)

    return 1


if __name__ == "__main__":
    sys.exit(main())

import hashlib
import json
import logging
import os
import sys

import psycopg2
import psycopg2.extras
from dotenv import load_dotenv
load_dotenv()

# ---------------- LOGGING ----------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger(__name__)

DEFAULT_ATTRIBUTION_ERROR = "no_git_attribution"
VALIDATOR_TYPE = os.environ.get("VALIDATOR_TYPE", "groq")


# ---------------- CONFIG ----------------
def load_config(config_path: str = None) -> dict:
    """Load database config from config.json.
    DB_PASSWORD environment variable overrides config.json password.
    """
    if config_path is None:
        config_path = os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "config.json"
        )

    if not os.path.exists(config_path):
        raise FileNotFoundError(f"Config file not found: {config_path}")

    with open(config_path, "r", encoding="utf-8") as f:
        config = json.load(f)

    if "database" not in config:
        raise KeyError("Missing 'database' section in config.json")

    db_config = config["database"].copy()

    env_password = os.environ.get("DB_PASSWORD")
    if env_password is not None:
        db_config["password"] = env_password
        logger.info("DB password loaded from environment variable.")
    else:
        logger.warning(
            "DB_PASSWORD not set — using password from config.json."
        )

    env_port = os.environ.get("PGPORT")
    if env_port is not None:
        db_config["port"] = int(env_port)
        logger.info("DB port loaded from PGPORT environment variable.")

    return db_config


# ---------------- HELPERS ----------------
def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def is_git_internal_path(file_path: str) -> bool:
    """True when the finding is under a .git directory (e.g. .git/config)."""
    normalized = (file_path or "").replace("\\", "/")
    return any(part == ".git" for part in normalized.split("/"))


def _relative_repo_path(file_path: str, repo_name: str) -> str:
    path = (file_path or "").replace("\\", "/")
    if not path:
        return ""
    for marker in (f"/{repo_name}/", f"/repos/{repo_name}/"):
        if marker in path:
            return path.split(marker, 1)[1]
    return path.lstrip("/")


def _secret_line_needles(secret: str) -> list[str]:
    """Substrings to locate the secret line in a source file."""
    s = (secret or "").strip()
    if not s:
        return []
    needles = [s]
    if len(s) >= 10:
        needles.append(s[:10])
    if "..." in s:
        for part in s.split("..."):
            part = part.strip()
            if len(part) >= 8:
                needles.append(part)
    # de-dupe, longest first
    seen: set[str] = set()
    out: list[str] = []
    for n in sorted(needles, key=len, reverse=True):
        if n not in seen:
            seen.add(n)
            out.append(n)
    return out


def resolve_secret_line(file_path: str, reported_line: int, secret: str) -> int:
    """
    Return 1-based line where secret content appears in file_path.
    Scanners often report match/metadata lines; search the file on disk when possible.
    """
    if reported_line < 1:
        reported_line = 1
    needles = _secret_line_needles(secret)
    if not needles or not file_path or not os.path.isfile(file_path):
        return reported_line

    try:
        with open(file_path, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except OSError:
        return reported_line

    if not lines:
        return reported_line

    def line_matches(line: str, needle: str, *, quoted_only: bool = False) -> bool:
        n = needle.strip()
        if not n:
            return False
        if f"'{n}'" in line or f'"{n}"' in line:
            return True
        if quoted_only:
            return False
        return len(n) >= 8 and n in line

    def matching_line_numbers() -> list[int]:
        hits: list[int] = []
        for i, line in enumerate(lines):
            if any(line_matches(line, n, quoted_only=True) for n in needles):
                hits.append(i + 1)
        if hits:
            return hits
        for i, line in enumerate(lines):
            if any(line_matches(line, n) for n in needles):
                hits.append(i + 1)
        return hits

    hits = matching_line_numbers()
    if not hits:
        return reported_line

    reported_idx = min(reported_line - 1, len(lines) - 1)
    window_start = max(0, reported_idx - 20)
    window_end = min(len(lines), reported_idx + 21)
    in_window = [ln for ln in hits if window_start <= ln - 1 < window_end]
    candidates = in_window if in_window else hits
    resolved = min(candidates, key=lambda ln: abs(ln - reported_line))

    if resolved != reported_line:
        logger.info(
            "Line corrected %s:%d -> %d",
            file_path,
            reported_line,
            resolved,
        )
    return resolved


def make_fingerprint(file_path: str, line_no: int) -> str:
    """
    One DB row per file path + line (all scanners merge into detected_by).
    Avoids duplicate rows for gitleaks/trufflehog/noseyparker on the same line.
    """
    return f"{file_path}:{line_no}"


def build_github_source_url(
    repo_url: str,
    repo_name: str,
    file_path: str,
    line_no: int,
    branch: str | None = None,
) -> str | None:
    repo_url = (repo_url or "").rstrip("/")
    if "github.com" not in repo_url:
        return None
    rel = _relative_repo_path(file_path, repo_name)
    if not rel:
        return None
    branch = (branch or "main").strip() or "main"
    return f"{repo_url}/blob/{branch}/{rel}#L{line_no}"


def extract_repo_url(file_url: str, fallback: str = "") -> str:
    if not file_url:
        return fallback
    try:
        for marker in ("/blob/", "/tree/", "/raw/"):
            if marker in file_url:
                return file_url.split(marker)[0]
        return file_url
    except Exception:
        return fallback


def validate_finding(item: dict, index: int) -> bool:
    required = ["tool", "file", "line", "secret", "validation"]
    for field in required:
        if field not in item:
            logger.error(
                "Finding #%d missing '%s' — skipping", index, field
            )
            return False
    return True


def normalize_is_likely_active(val):
    """Store as TEXT: 'true' | 'false' | 'unknown'."""
    if val is None:
        return None
    if val is True:
        return "true"
    if val is False:
        return "false"
    s = str(val).strip().lower()
    if s in ("true", "false", "unknown"):
        return s
    return None


def resolve_attribution(item: dict) -> tuple[str | None, str]:
    """Return (commit_hash, attribution_error) satisfying chk_attribution_result."""
    commit_hash = (item.get("commit") or "").strip() or None
    attribution_error = (item.get("attribution_error") or "").strip() or None

    if not commit_hash and not attribution_error:
        attribution_error = DEFAULT_ATTRIBUTION_ERROR

    return commit_hash, attribution_error


def maintain_repo_secrets(cur, repo_id: int) -> dict[str, int]:
    """
    Enforce catalog invariants after each scan (same repo):
      - delete .git paths
      - merge duplicate (file_path, line_number) rows
      - align fingerprint to file:line
    """
    stats = {"git_deleted": 0, "duplicates_merged": 0, "fingerprints_updated": 0}

    cur.execute(
        "SELECT id, file_path FROM secrets WHERE repo_id = %s",
        (repo_id,),
    )
    git_ids = [
        row[0]
        for row in cur.fetchall()
        if is_git_internal_path(row[1] or "")
    ]
    if git_ids:
        cur.execute("DELETE FROM secrets WHERE id = ANY(%s)", (git_ids,))
        stats["git_deleted"] = len(git_ids)
        logger.info("Removed %d .git finding(s) for repo_id=%s", len(git_ids), repo_id)

    cur.execute(
        """
        SELECT id, file_path, line_number, detected_by
        FROM secrets
        WHERE repo_id = %s
        ORDER BY file_path, line_number, id
        """,
        (repo_id,),
    )
    groups: dict[tuple, list] = {}
    for row in cur.fetchall():
        key = (row[1], row[2])
        groups.setdefault(key, []).append(row)

    for (file_path, line_no), members in groups.items():
        if len(members) < 2:
            continue
        keep_id = members[0][0]
        drop_ids = [m[0] for m in members[1:]]
        tools: list[str] = []
        for m in members:
            tools.extend(m[3] or [])
        tools = sorted({t for t in tools if t})
        cur.execute(
            "UPDATE secrets SET detected_by = %s, updated_at = NOW() WHERE id = %s",
            (tools, keep_id),
        )
        cur.execute("DELETE FROM secrets WHERE id = ANY(%s)", (drop_ids,))
        stats["duplicates_merged"] += len(drop_ids)
        logger.info(
            "Merged duplicate %s:%s — kept id=%s, deleted %s",
            file_path,
            line_no,
            keep_id,
            drop_ids,
        )

    cur.execute(
        "SELECT id, file_path, line_number FROM secrets WHERE repo_id = %s",
        (repo_id,),
    )
    for secret_id, file_path, line_no in cur.fetchall():
        new_fp = make_fingerprint(file_path, line_no)
        cur.execute(
            """
            UPDATE secrets
            SET fingerprint = %s, updated_at = NOW()
            WHERE id = %s AND fingerprint IS DISTINCT FROM %s
            """,
            (new_fp, secret_id, new_fp),
        )
        stats["fingerprints_updated"] += cur.rowcount

    return stats


def upsert_repository(cur, repo_name: str, repo_url: str) -> int:
    cur.execute(
        """
        INSERT INTO repositories (name, url, created_at)
        VALUES (%s, %s, NOW())
        ON CONFLICT (url) DO UPDATE
            SET name = EXCLUDED.name
        RETURNING id
        """,
        (repo_name, repo_url),
    )
    return cur.fetchone()[0]


# ---------------- MAIN PIPELINE ----------------
def process(json_path: str, mark_stale_inactive: bool = True) -> None:
    """Ingest enriched-findings.json into PostgreSQL."""

    if not os.path.isfile(json_path):
        raise ValueError(f"json_path does not exist: {json_path}")

    db_config = load_config()
    conn = None
    cur = None

    try:
        conn = psycopg2.connect(**db_config)
        cur = conn.cursor()

        with open(json_path, "r", encoding="utf-8") as f:
            raw = json.load(f)

        if isinstance(raw, dict):
            findings = raw.get("results", [])
        elif isinstance(raw, list):
            findings = raw
        else:
            raise ValueError(f"Unsupported JSON shape in {json_path}")

        if not findings:
            logger.warning("No findings in %s — nothing to process.", json_path)
            return

        repo_url = extract_repo_url(findings[0].get("url", ""), fallback="unknown")
        repo_name = (
            repo_url.rstrip("/").split("/")[-1] if repo_url != "unknown" else "unknown"
        )
        scanners_used = sorted(
            {item.get("tool") for item in findings if item.get("tool")}
        )

        repo_id = upsert_repository(cur, repo_name, repo_url)
        logger.info("Repository: %s (id=%s)", repo_name, repo_id)

        cur.execute(
            """
            INSERT INTO scan_runs (repo_id, started_at, status, scanners_used, created_at)
            VALUES (%s, NOW(), 'running', %s, NOW())
            RETURNING id
            """,
            (repo_id, scanners_used),
        )
        scan_run_id = cur.fetchone()[0]
        logger.info("Scan run started: id=%s", scan_run_id)

        processed = 0
        skipped = 0
        seen_fingerprints: list[str] = []

        for index, item in enumerate(findings):
            if not validate_finding(item, index):
                skipped += 1
                continue

            file_path = item["file"]
            if is_git_internal_path(file_path):
                logger.info(
                    "Skipped #%d: .git path not stored (%s)", index, file_path
                )
                skipped += 1
                continue

            reported_line = int(item["line"])
            secret = item["secret"]
            tool = item["tool"]
            validation = item.get("validation") or {}

            line_no = resolve_secret_line(file_path, reported_line, secret)
            source_url = build_github_source_url(
                repo_url,
                repo_name,
                file_path,
                line_no,
                item.get("branch") or item.get("branch_name"),
            ) or item.get("url")

            secret_hash = sha256(secret)
            fingerprint = make_fingerprint(file_path, line_no)
            seen_fingerprints.append(fingerprint)

            # --- secrets (upsert) ---
            cur.execute(
                """
                INSERT INTO secrets (
                    repo_id, scan_run_id, tool, secret_type,
                    file_path, line_number, secret_hash, source_url,
                    detected_by, fingerprint, is_active, secret_status,
                    last_seen_at, created_at
                )
                VALUES (
                    %s, %s, %s, %s,
                    %s, %s, %s, %s,
                    %s, %s, TRUE, 'OPEN',
                    NOW(), NOW()
                )
                ON CONFLICT (repo_id, file_path, line_number) DO UPDATE SET
                    scan_run_id  = EXCLUDED.scan_run_id,
                    tool         = EXCLUDED.tool,
                    line_number  = EXCLUDED.line_number,
                    secret_hash  = EXCLUDED.secret_hash,
                    secret_type  = CASE
                        WHEN length(COALESCE(EXCLUDED.secret_type, ''))
                             > length(COALESCE(secrets.secret_type, ''))
                            THEN EXCLUDED.secret_type
                        ELSE secrets.secret_type
                    END,
                    source_url   = EXCLUDED.source_url,
                    is_active    = TRUE,
                    last_seen_at = NOW(),
                    secret_status = CASE
                        WHEN secrets.secret_status = 'ACCEPTED_RISK'
                            THEN secrets.secret_status
                        WHEN secrets.secret_status = 'RESOLVED'
                             AND NOT secrets.is_active
                            THEN 'OPEN'
                        ELSE secrets.secret_status
                    END,
                    detected_by  = (
                        SELECT ARRAY(
                            SELECT DISTINCT unnest(
                                COALESCE(secrets.detected_by, '{}') || EXCLUDED.detected_by
                            )
                        )
                    ),
                    updated_at   = NOW()
                RETURNING id, secret_status, (xmax = 0) AS inserted
                """,
                (
                    repo_id,
                    scan_run_id,
                    tool,
                    item.get("rule"),
                    file_path,
                    line_no,
                    secret_hash,
                    source_url,
                    [tool],
                    fingerprint,
                ),
            )
            row = cur.fetchone()
            secret_id, current_status, inserted = row[0], row[1], row[2]

            # Edge: finding removed then detected again → log reopen once
            if not inserted and current_status == "OPEN":
                cur.execute(
                    """
                    INSERT INTO secret_status_history (
                        secret_id, old_status, new_status,
                        changed_by, change_reason
                    )
                    SELECT %s, 'RESOLVED', 'OPEN', 'system', 'reappeared_in_scan'
                    WHERE EXISTS (
                        SELECT 1 FROM secret_status_history h
                        WHERE h.secret_id = %s
                          AND h.change_reason = 'removed_from_repo'
                          AND h.new_status = 'RESOLVED'
                          AND NOT EXISTS (
                              SELECT 1 FROM secret_status_history h2
                              WHERE h2.secret_id = %s
                                AND h2.change_reason = 'reappeared_in_scan'
                          )
                    )
                    """,
                    (secret_id, secret_id, secret_id),
                )

            # --- git metadata (always upsert; satisfies attribution CHECK) ---
            commit_hash, attribution_error = resolve_attribution(item)
            cur.execute(
                """
                INSERT INTO secret_git_metadata (
                    secret_id, commit_hash, branch_name,
                    author_name, author_email, author_date,
                    committer_name, committer_email, committer_date,
                    attribution_error, created_at
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, NOW())
                ON CONFLICT (secret_id) DO UPDATE SET
                    commit_hash       = EXCLUDED.commit_hash,
                    branch_name       = EXCLUDED.branch_name,
                    author_name       = EXCLUDED.author_name,
                    author_email      = EXCLUDED.author_email,
                    author_date       = EXCLUDED.author_date,
                    committer_name    = EXCLUDED.committer_name,
                    committer_email   = EXCLUDED.committer_email,
                    committer_date    = EXCLUDED.committer_date,
                    attribution_error = EXCLUDED.attribution_error,
                    updated_at        = NOW()
                """,
                (
                    secret_id,
                    commit_hash,
                    item.get("branch") or item.get("branch_name"),
                    item.get("author_name"),
                    item.get("author_email"),
                    item.get("author_date"),
                    item.get("committer_name"),
                    item.get("committer_email"),
                    item.get("committer_date"),
                    attribution_error,
                ),
            )

            # --- validation (upsert) ---
            cur.execute(
                """
                INSERT INTO secret_validations (
                    secret_id, validator_type, validator_model,
                    ok, verdict, verdict_legacy, confidence, risk_score,
                    is_likely_active, secret_kind, reasoning, evidence,
                    validated_at
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, NOW())
                ON CONFLICT (secret_id) DO UPDATE SET
                    validator_type   = EXCLUDED.validator_type,
                    validator_model  = EXCLUDED.validator_model,
                    ok               = EXCLUDED.ok,
                    verdict          = EXCLUDED.verdict,
                    verdict_legacy   = EXCLUDED.verdict_legacy,
                    confidence       = EXCLUDED.confidence,
                    risk_score       = EXCLUDED.risk_score,
                    is_likely_active = EXCLUDED.is_likely_active,
                    secret_kind      = EXCLUDED.secret_kind,
                    reasoning        = EXCLUDED.reasoning,
                    evidence         = EXCLUDED.evidence,
                    validated_at     = NOW(),
                    updated_at       = NOW()
                """,
                (
                    secret_id,
                    VALIDATOR_TYPE,
                    validation.get("model"),
                    bool(validation.get("ok", True)),
                    validation.get("verdict"),
                    validation.get("verdict_legacy"),
                    validation.get("confidence"),
                    validation.get("risk_score"),
                    normalize_is_likely_active(
                        validation.get("is_likely_active")
                    ),
                    validation.get("secret_kind"),
                    validation.get("reasoning"),
                    validation.get("evidence") or [],
                ),
            )

            # Auto-resolve: no manual "mark RESOLVED" step for committers
            verdict = validation.get("verdict")
            verdict_legacy = validation.get("verdict_legacy")
            if verdict == "FALSE_POSITIVE" or verdict_legacy == "false_positive":
                cur.execute(
                    "SELECT secret_status FROM secrets WHERE id = %s",
                    (secret_id,),
                )
                st_row = cur.fetchone()
                if st_row and st_row[0] not in ("RESOLVED", "ACCEPTED_RISK"):
                    cur.execute(
                        """
                        SELECT set_secret_status(
                            %s, 'RESOLVED', 'system', 'false_positive'
                        )
                        """,
                        (secret_id,),
                    )
                    logger.info(
                        "Auto-resolved #%d (false positive): %s:%s",
                        index,
                        file_path,
                        line_no,
                    )

            processed += 1
            logger.info(
                "Processed #%d: %s:%s (%s)", index, file_path, line_no, tool
            )

        # Mark secrets not seen in this run as inactive (same repo)
        if mark_stale_inactive and seen_fingerprints:
            cur.execute(
                """
                UPDATE secrets
                SET is_active = FALSE, updated_at = NOW()
                WHERE repo_id = %s
                  AND is_active = TRUE
                  AND fingerprint <> ALL(%s)
                RETURNING id, secret_status
                """,
                (repo_id, seen_fingerprints),
            )
            stale_rows = cur.fetchall()
            for sid, old_status in stale_rows:
                if old_status in ("OPEN", "IN_PROGRESS"):
                    cur.execute(
                        "SELECT set_secret_status(%s, 'RESOLVED', 'system', 'removed_from_repo')",
                        (sid,),
                    )
            if stale_rows:
                logger.info(
                    "Marked %d stale secret(s) inactive", len(stale_rows)
                )

        maint = maintain_repo_secrets(cur, repo_id)
        if any(maint.values()):
            logger.info("Post-scan maintenance: %s", maint)

        cur.execute(
            """
            UPDATE scan_runs
            SET status = 'completed', completed_at = NOW()
            WHERE id = %s
            """,
            (scan_run_id,),
        )

        conn.commit()
        logger.info("Done — processed: %d, skipped: %d", processed, skipped)

    except Exception as e:
        logger.error("Pipeline failed: %s", e, exc_info=True)
        if conn:
            conn.rollback()
            logger.info("Transaction rolled back.")
        raise

    finally:
        if cur:
            try:
                cur.close()
            except Exception:
                pass
        if conn:
            try:
                conn.close()
            except Exception:
                pass


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 database.py <enriched-findings.json>")
        sys.exit(1)

    json_path = sys.argv[1]
    try:
        process(json_path)
    except Exception as e:
        logger.error("Fatal: %s", e)
        sys.exit(1)

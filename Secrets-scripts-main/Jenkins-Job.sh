# Jenkins "Execute shell"
# Parameters: REPO_URL, BRANCH, REPO_NAME, GIT_TOKEN
# Optional: SEND_ALERTS=true

ssh root@nlp-dbactm-dv12 << EOF
set -e
export REPO_URL="$REPO_URL"
export BRANCH="$BRANCH"
export REPO_NAME="$REPO_NAME"
export GIT_TOKEN="$GIT_TOKEN"
export SEND_ALERTS="${SEND_ALERTS:-true}"

VENV=/opt/scripts/venv/bin
SCRIPTS=/opt/scripts
REPO_PATH="/opt/repos/\$REPO_NAME"

stage_start() { STAGE_NAME="\$1"; STAGE_TS=\$(date +%s); echo "[*] STAGE START: \$STAGE_NAME (\$(date '+%Y-%m-%d %H:%M:%S'))"; }
stage_end()   { echo "[✔] STAGE END: \$STAGE_NAME — \$(( \$(date +%s) - STAGE_TS ))s"; }

PIPELINE_START=\$(date +%s)

echo "[*] Installing Python dependencies..."
stage_start "pip install"
\$VENV/pip install -q -r \$SCRIPTS/requirements.txt
stage_end

if [ -f \$SCRIPTS/.env ]; then
    eval "\$(\$VENV/python3 \$SCRIPTS/load_env_exports.py \$SCRIPTS/.env)"
fi

echo "[*] Running secret scan..."
stage_start "secret-scan"
\$SCRIPTS/secret-scan.sh "\$REPO_URL" "\$BRANCH" "\$REPO_NAME" "\$GIT_TOKEN"
stage_end

LATEST_REPORT=\$(ls -td /opt/reports/* | head -1)
echo "[*] Latest report: \$LATEST_REPORT"

echo "[*] Running normalization..."
stage_start "normalize_secrets"
\$VENV/python3 \$SCRIPTS/normalize_secrets.py "\$LATEST_REPORT" "\$REPO_NAME" "\$REPO_URL"
stage_end

echo "[*] Splitting findings (Tier-1 DB cache)..."
stage_start "finding_cache split"
\$VENV/python3 \$SCRIPTS/finding_cache.py --env-file \$SCRIPTS/.env \\
    split "\$LATEST_REPORT" "\$REPO_NAME" "\$REPO_PATH"
stage_end

PENDING_COUNT=0
if [ -f "\$LATEST_REPORT/normalized-secrets-pending.json" ]; then
    PENDING_COUNT=\$(\$VENV/python3 -c "import json; print(len(json.load(open('\$LATEST_REPORT/normalized-secrets-pending.json'))))")
fi
echo "[*] Pending code graph: \$PENDING_COUNT"

if [ "\$PENDING_COUNT" -gt 0 ]; then
    echo "[*] Running code graph (pending only)..."
    stage_start "code_graph"
    \$VENV/python3 \$SCRIPTS/code_graph.py \\
        "\$REPO_PATH" "\$LATEST_REPORT" \\
        -i "\$LATEST_REPORT/normalized-secrets-pending.json" \\
        -o "\$LATEST_REPORT/final-analysis-pending.json"
    stage_end
else
    echo "[*] All findings cached — skipping code graph"
fi

echo "[*] Merging cached + new context..."
stage_start "finding_cache merge"
\$VENV/python3 \$SCRIPTS/finding_cache.py merge "\$LATEST_REPORT" --export-needs-validation
stage_end

NEED_VAL_COUNT=0
if [ -f "\$LATEST_REPORT/findings-needing-validation.json" ]; then
    NEED_VAL_COUNT=\$(\$VENV/python3 -c "import json; print(len(json.load(open('\$LATEST_REPORT/findings-needing-validation.json'))))")
fi
echo "[*] Pending Groq validation: \$NEED_VAL_COUNT"

if [ "\$NEED_VAL_COUNT" -gt 0 ]; then
    echo "[*] Running Groq validation..."
    stage_start "validate_findings"
    \$VENV/python3 \$SCRIPTS/validate_findings.py \\
        "\$LATEST_REPORT/findings-needing-validation.json" \\
        --output "\$LATEST_REPORT/validated-findings-pending.json"
    stage_end
else
    echo "[*] All findings validated in cache — skipping Groq"
fi

echo "[*] Building validated-findings.json..."
stage_start "merge validated"
export LATEST_REPORT="\$LATEST_REPORT"
\$VENV/python3 << 'PYMERGE'
import json, os
report = os.environ["LATEST_REPORT"]
cached = []
cp = os.path.join(report, "cached-findings.json")
if os.path.isfile(cp):
    with open(cp) as f:
        cached = json.load(f)
pending = []
pp = os.path.join(report, "validated-findings-pending.json")
if os.path.isfile(pp):
    with open(pp) as f:
        data = json.load(f)
    pending = data.get("results", data) if isinstance(data, dict) else data
merged = {"results": cached + pending}
out_path = os.path.join(report, "validated-findings.json")
with open(out_path, "w") as f:
    json.dump(merged, f, indent=2)
print("[✔] validated-findings.json: %d cached + %d new = %d total" % (
    len(cached), len(pending), len(merged["results"])))
PYMERGE
stage_end

echo "[*] Persisting finding cache (next scan)..."
stage_start "finding_cache upsert"
\$VENV/python3 \$SCRIPTS/finding_cache.py --env-file \$SCRIPTS/.env \\
    upsert "\$LATEST_REPORT" "\$REPO_NAME" "\$REPO_PATH"
stage_end

echo "[*] Running commit attribution..."
stage_start "attribute_secrets"
\$VENV/python3 \$SCRIPTS/attribute_secrets.py \\
    "\$LATEST_REPORT/validated-findings.json" \\
    "\$REPO_PATH" \\
    --enriched-json "\$LATEST_REPORT/enriched-findings.json" \\
    --filter-verdict all
stage_end

echo "[*] Cleaning up intermediate JSON..."
if [ ! -f "\$LATEST_REPORT/enriched-findings.json" ]; then
    echo "[!] enriched-findings.json missing" >&2
    exit 1
fi
find "\$LATEST_REPORT" -maxdepth 1 -type f -name '*.json' \\
    ! -name 'enriched-findings.json' -delete

ls -lh "\$LATEST_REPORT"

echo "[*] Applying database schema (idempotent)..."
stage_start "schema.sql"
if command -v psql >/dev/null 2>&1 && [ -n "\${PGHOST:-}" ] && [ -n "\${PGDATABASE:-}" ]; then
    export PGPASSWORD="\${PGPASSWORD:-\$DB_PASSWORD}"
    psql -v ON_ERROR_STOP=1 -h "\$PGHOST" -p "\${PGPORT:-5432}" \\
        -U "\${PGUSER:-secretscan}" -d "\$PGDATABASE" -f "\$SCRIPTS/schema.sql"
else
    echo "[!] Skipping schema — PGHOST/PGDATABASE not set"
fi
stage_end

echo "[*] Ingesting into PostgreSQL..."
stage_start "database.py"
\$VENV/python3 \$SCRIPTS/database.py "\$LATEST_REPORT/enriched-findings.json"
stage_end

\$VENV/python3 \$SCRIPTS/workflow.py queue --repo "\$REPO_NAME"

if [ "\$SEND_ALERTS" = "true" ]; then
    \$VENV/python3 \$SCRIPTS/workflow.py test-smtp
    stage_start "workflow send"
    \$VENV/python3 \$SCRIPTS/workflow.py send --repo "\$REPO_NAME"
    stage_end
else
    echo "[*] SEND_ALERTS not true — skip email"
fi

echo "[✔] Total pipeline: \$(( \$(date +%s) - PIPELINE_START ))s"
echo "[✔] Pipeline completed successfully"
EOF

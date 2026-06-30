# Secrets Scanning Pipeline

Automation scripts for scanning Git repositories for leaked secrets, enriching findings with code context and git attribution, validating likely risk with Groq, storing results in PostgreSQL, and optionally emailing responsible owners.

## What It Does

The pipeline:

1. Clones or updates a target Git repository.
2. Runs three secret scanners in parallel:
   - Gitleaks
   - TruffleHog
   - NoseyParker
3. Normalizes scanner outputs into a common JSON format.
4. Uses a PostgreSQL-backed finding cache to skip repeated analysis.
5. Runs code context analysis on new findings.
6. Validates findings with Groq.
7. Attributes findings to commits, authors, and committers using `git blame`.
8. Ingests enriched findings into PostgreSQL.
9. Queues and sends email alerts for active findings.

## Repository Layout

```text
.
├── secret-scan.sh          # Clone/update repo and run scanners
├── Jenkins-Job.sh          # Jenkins execute-shell pipeline
├── normalize_secrets.py    # Normalize scanner JSON outputs
├── finding_cache.py        # PostgreSQL-backed cache for repeated findings
├── code_graph.py           # Code context and usage analysis
├── validate_findings.py    # Groq validation for findings
├── attribute_secrets.py    # Git blame attribution
├── database.py             # PostgreSQL ingestion
├── workflow.py             # Alert queue and SMTP email delivery
├── schema.sql              # PostgreSQL schema
├── config.example.json     # Example database connection config
└── requirements.txt        # Python dependencies
```

## Prerequisites

- Python 3.12+
- Docker
- Git
- PostgreSQL
- Jenkins, if running the provided Jenkins job
- Network access to:
  - target Git repositories
  - Docker registries for scanner images
  - Groq API
  - SMTP server, if alerts are enabled

## Installation

Create and activate a virtual environment:

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

Apply the PostgreSQL schema:

```bash
psql "$DATABASE_URL" -f schema.sql
```

## Configuration

Create a `.env` file for runtime secrets and service configuration. Do not commit real credentials.

```bash
cp .env.example .env
```

```bash
GROQ_API_KEY=your_groq_api_key
GROQ_MODEL=llama-3.1-8b-instant

PGHOST=localhost
PGPORT=5432
PGDATABASE=secrets_db
PGUSER=secretscan
PGPASSWORD=your_database_password
DB_PASSWORD=your_database_password

SMTP_HOST=smtp.gmail.com
SMTP_PORT=465
SMTP_USE_SSL=true
SMTP_USER=your_email@example.com
SMTP_PASSWORD=your_smtp_password
SMTP_FROM=your_email@example.com

SECURITY_TEAM_NAME=Security team
ALERT_REMINDER_DAYS=7
SKIP_EMAIL_DOMAINS=users.noreply.github.com,noreply.github.com

# Validation thresholds (0 disables a filter)
CONFIDENCE_MIN=0.6
SEVERITY_MIN=7
```

Create a local `config.json` from the example database configuration:

```bash
cp config.example.json config.json
```

`database.py` reads database settings from `config.json`, with `DB_PASSWORD` overriding the password in that file.

## Validation thresholds

Optional filters applied after Groq validation:

| Variable | Default in `.env.example` | Meaning |
|----------|---------------------------|---------|
| `CONFIDENCE_MIN` | `0.6` | Skip findings with Groq confidence below this value |
| `SEVERITY_MIN` | `7` | Skip findings with `risk_score` below this value (7+ = High/Critical) |

Set either variable to `0` to disable that filter.

Groq token usage (optional, in `.env`):

| Variable | Default | Meaning |
|----------|---------|---------|
| `GROQ_MAX_TOKENS` | `220` | Max output tokens per validation API call |
| `GROQ_VALIDATION_RETRIES` | `6` | Retries per finding on rate-limit / transient errors |
| `GROQ_VALIDATION_WORKERS` | `1` | Parallel validation workers (`1` reduces 429 errors) |

CLI flags `--max-tokens`, `--retries`, and `--workers` override these env values when provided.

These thresholds are used when:
- annotating validation results in `validate_findings.py`
- filtering enriched output in `attribute_secrets.py`
- sending email alerts in `workflow.py`

Severity mapping in the dashboard:

| `risk_score` | Severity |
|--------------|----------|
| 9–10 | Critical |
| 7–8 | High |
| 4–6 | Medium |
| 1–3 | Low |

## Running A Scan

Run the scanner script directly:

```bash
./secret-scan.sh "<repo_url>" "<branch>" "<repo_name>" "<git_token>"
```

Example:

```bash
./secret-scan.sh "https://github.com/org/project.git" "main" "project" "$GIT_TOKEN"
```

Reports are written under:

```text
/opt/reports/<repo_name>-<timestamp>/
```

Cloned repositories are stored under:

```text
/opt/repos/<repo_name>/
```

## Full Pipeline Flow

The Jenkins script runs the full workflow:

```text
secret-scan.sh
  -> normalize_secrets.py
  -> finding_cache.py split
  -> code_graph.py
  -> finding_cache.py merge
  -> validate_findings.py
  -> finding_cache.py upsert
  -> attribute_secrets.py
  -> schema.sql
  -> database.py
  -> workflow.py queue
  -> workflow.py send
```

Expected Jenkins parameters:

```text
REPO_URL
BRANCH
REPO_NAME
GIT_TOKEN
SEND_ALERTS=true|false
```

## Useful Commands

Normalize scanner output:

```bash
python3 normalize_secrets.py "<report_dir>" "<repo_name>" "<repo_url>"
```

Split cached and pending findings:

```bash
python3 finding_cache.py --env-file .env split "<report_dir>" "<repo_name>" "<repo_path>"
```

Run code graph on pending findings:

```bash
python3 code_graph.py "<repo_path>" "<report_dir>" \
  -i "<report_dir>/normalized-secrets-pending.json" \
  -o "<report_dir>/final-analysis-pending.json"
```

Validate findings with Groq:

```bash
python3 validate_findings.py "<report_dir>/findings-needing-validation.json" \
  --output "<report_dir>/validated-findings-pending.json"
```

Attribute findings to git commits:

```bash
python3 attribute_secrets.py "<report_dir>/validated-findings.json" "<repo_path>" \
  --enriched-json "<report_dir>/enriched-findings.json" \
  --filter-verdict all
```

Ingest enriched findings into PostgreSQL:

```bash
python3 database.py "<report_dir>/enriched-findings.json"
```

Inspect alert queue:

```bash
python3 workflow.py queue --repo "<repo_name>"
```

Send alerts:

```bash
python3 workflow.py send --repo "<repo_name>"
```

Dry-run alerts:

```bash
python3 workflow.py send --repo "<repo_name>" --dry-run
```

Test SMTP:

```bash
python3 workflow.py test-smtp
```

## Output Files

Common files generated inside a report directory:

```text
gitleaks.json
trufflehog.json
noseyparker.json
normalized-secrets.json
normalized-secrets-pending.json
cached-findings.json
final-analysis.json
findings-needing-validation.json
validated-findings.json
enriched-findings.json
```

The Jenkins job deletes intermediate JSON files after producing `enriched-findings.json`.

## Database

`schema.sql` creates the main tables and views:

- `repositories`
- `scan_runs`
- `secrets`
- `secret_git_metadata`
- `secret_validations`
- `secret_alerts`
- `secret_status_history`
- `users`
- `v_secrets_alert_queue`

The schema is idempotent and can be reapplied during pipeline runs.

## Security Notes

- Do not commit real `.env` files, API keys, SMTP credentials, Git tokens, or database passwords.
- Prefer environment variables for secrets. `DB_PASSWORD` overrides the password in `config.json`.
- Rotate any credential found by the scanners before marking a finding resolved.
- Avoid sending secret values by email. The alert templates intentionally warn recipients not to include secrets in replies.

## Troubleshooting

If Docker scanners fail, verify Docker is running and the scanner images can be pulled.

If Groq validation fails, check `GROQ_API_KEY`, network access, and rate limits. Use `--workers 1` in `validate_findings.py` to reduce 429 errors.

If SMTP fails, run:

```bash
python3 workflow.py test-smtp
```

For Gmail, port `465` with SSL is usually expected:

```bash
SMTP_PORT=465
SMTP_USE_SSL=true
```

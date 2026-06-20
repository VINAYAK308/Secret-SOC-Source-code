# Secret SOC Complete Project

Secret SOC is an end-to-end secret detection and response system. It scans Git repositories for leaked secrets, enriches each finding with validation and attribution data, stores results in PostgreSQL, and provides a web dashboard for security teams to review, track, and manage findings.

## Project Components

The project is split into two main folders:

- `Secrets-scripts-main/` contains the scanning and enrichment pipeline.
- `Secret-SOC/` contains the FastAPI dashboard used to view and manage findings.

Both components use the same PostgreSQL database schema so scanner output can be viewed directly in the dashboard.

## Features

- Runs multiple secret scanners: Gitleaks, TruffleHog, and NoseyParker.
- Normalizes scanner results into a common JSON format.
- Caches repeated findings to reduce duplicate validation work.
- Performs code context analysis for detected secrets.
- Validates findings with the Groq API.
- Attributes findings to commits, authors, and committers using Git metadata.
- Stores repositories, scan runs, findings, validations, attribution, alerts, and audit history in PostgreSQL.
- Provides a FastAPI and Jinja2 web dashboard.
- Supports login, JWT sessions, and role-based access control.
- Tracks finding workflow status: `OPEN`, `IN_PROGRESS`, `RESOLVED`, and `ACCEPTED_RISK`.
- Provides an alert queue for initial and reminder notifications.

## Repository Layout

```text
Final-Project/
├── Secrets-scripts-main/
│   ├── secret-scan.sh
│   ├── Jenkins-Job.sh
│   ├── normalize_secrets.py
│   ├── finding_cache.py
│   ├── code_graph.py
│   ├── validate_findings.py
│   ├── attribute_secrets.py
│   ├── database.py
│   ├── workflow.py
│   ├── schema.sql
│   ├── config.example.json
│   ├── .env.example
│   └── requirements.txt
├── Secret-SOC/
│   ├── app/
│   ├── run.py
│   ├── schema.sql
│   ├── seed_users.sql
│   ├── Dockerfile
│   ├── docker-compose.yml
│   ├── .env.example
│   └── requirements.txt
└── README.md
```

## Prerequisites

- Python 3.12+
- PostgreSQL
- Git
- Docker, required by the scanner containers
- Jenkins, optional for automated pipeline execution
- Groq API key for validation
- SMTP credentials, optional for email alerts

## Database Setup

Create the database and apply the schema. The dashboard and scanner pipeline share the same schema.

```bash
createdb secrets_db
psql -d secrets_db -f Secret-SOC/schema.sql
psql -d secrets_db -f Secret-SOC/seed_users.sql
```

If your PostgreSQL user, password, host, or port differ, update the local `.env` files in both components.

## Scanner Pipeline Setup

```bash
cd Secrets-scripts-main
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
cp config.example.json config.json
```

Edit `.env` and `config.json` with local values:

- `GROQ_API_KEY`
- `PGHOST`, `PGPORT`, `PGDATABASE`, `PGUSER`, `PGPASSWORD`
- `DB_PASSWORD`
- SMTP settings, if alert emails are enabled

Run a scan:

```bash
./secret-scan.sh "<repo_url>" "<branch>" "<repo_name>" "<git_token>"
```

The Jenkins job runs the full pipeline:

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

The Jenkins **Execute shell** script is included in `Secrets-scripts-main/Jenkins-Job.sh`. Copy that script into the Jenkins job's Execute shell build step and provide the required Jenkins parameters such as `REPO_URL`, `BRANCH`, `REPO_NAME`, `GIT_TOKEN`, and `SEND_ALERTS`.

## Dashboard Setup

```bash
cd Secret-SOC
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python run.py
```

Open the dashboard:

```text
http://localhost:5002
```

Default demo users:

- `admin` / `admin123`
- `reviewer` / `reviewer123`

## Dashboard Pages

- `/` shows dashboard metrics and charts.
- `/findings` lists findings with filters, detail drawer, status updates, and audit history.
- `/repositories` lists scanned repositories and latest scan status.
- `/scan` allows admins to trigger scans.
- `/alerts` shows alert queue information.
- `/login` signs users in.

## Dashboard API

- `GET /api/health`
- `GET /api/findings`
- `GET /api/findings/stats`
- `GET /api/findings/trend`
- `PUT /api/findings/{id}/status`
- `GET /api/findings/{id}/history`
- `GET /api/repositories`
- `POST /api/scan/trigger`
- `GET /api/scan/runs/{id}`
- `GET /api/alerts/queue`
- `GET /api/alerts/summary`
- `POST /api/auth/login`
- `POST /api/auth/verify`

## Docker Dashboard Run

PostgreSQL must already be running on the host machine.

```bash
cd Secret-SOC
cp .env.example .env
docker compose up --build
```

The container connects to host PostgreSQL through `host.docker.internal`.

## Generated Files

The scanner creates report files such as:

- `gitleaks.json`
- `trufflehog.json`
- `noseyparker.json`
- `normalized-secrets.json`
- `cached-findings.json`
- `final-analysis.json`
- `validated-findings.json`
- `enriched-findings.json`

These files are generated runtime outputs and should not be submitted as source code unless specifically requested.

## Security Notes

- Do not commit real `.env` files.
- Do not submit API keys, Git tokens, SMTP credentials, database passwords, or JWT secrets.
- Use `.env.example` and `config.example.json` as templates only.
- Rotate any credential that is found by the scanners before marking a finding resolved.
- Avoid sending raw secret values by email or chat.

## Submission Notes

For source-code submission, include the source folders and example configuration files only. Exclude local secrets, virtual environments, Git metadata, caches, logs, generated reports, and build outputs.

If a zip archive is required, create it from the cleaned source folders after confirming the archive does not contain secrets or generated outputs.

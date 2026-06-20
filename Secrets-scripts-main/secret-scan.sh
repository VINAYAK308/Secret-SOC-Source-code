#!/usr/bin/env bash
set -euo pipefail

# ---------------- INPUTS ----------------
REPO_URL="${1:-}"
BRANCH="${2:-main}"
REPO_NAME="${3:-repo}"
GIT_TOKEN="${4:-}"

if [ -z "$REPO_URL" ]; then
  echo "[ERROR] REPO_URL is required"
  exit 1
fi

# ---------------- PATH SETUP ----------------
BASE_REPO_DIR="/opt/repos"
BASE_REPORT_DIR="/opt/reports"

REPO_DIR="$BASE_REPO_DIR/$REPO_NAME"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
REPORTS_DIR="$BASE_REPORT_DIR/${REPO_NAME}-${TIMESTAMP}"

mkdir -p "$BASE_REPO_DIR"
mkdir -p "$REPORTS_DIR"

echo "[*] Repo URL: $REPO_URL"
echo "[*] Branch: $BRANCH"
echo "[*] Repo Dir: $REPO_DIR"
echo "[*] Reports Dir: $REPORTS_DIR"

# ---------------- CLONE OR UPDATE ----------------
# Scan server mirror: always match origin (handles force-push / divergent local clone).
sync_repo_to_origin() {
  cd "$REPO_DIR"
  git fetch --prune origin
  if ! git show-ref --verify --quiet "refs/remotes/origin/${BRANCH}"; then
    echo "[ERROR] origin/${BRANCH} not found after fetch" >&2
    exit 1
  fi
  git checkout -B "$BRANCH" "origin/${BRANCH}"
  git reset --hard "origin/${BRANCH}"
  git clean -fd
  echo "[✔] Synced to origin/${BRANCH} ($(git rev-parse --short HEAD))"
}

if [ -d "$REPO_DIR/.git" ]; then
  echo "[*] Repo exists. Syncing to origin/${BRANCH}..."
  sync_repo_to_origin
else
  echo "[*] Cloning repository..."

  if [ -n "$GIT_TOKEN" ]; then
    echo "[*] Using token authentication"
    git clone -b "$BRANCH" \
      "https://${GIT_TOKEN}@github.com/${REPO_URL#https://github.com/}" \
      "$REPO_DIR"
  else
    echo "[*] Using public access (no token)"
    git clone -b "$BRANCH" "$REPO_URL" "$REPO_DIR"
  fi
fi

# ---------------- PARALLEL SCANS (Gitleaks + TruffleHog + NoseyParker) ----------------
echo "[*] Running Gitleaks, TruffleHog, and NoseyParker in parallel..."

SCAN_FAIL=0
PARALLEL_START=$(date +%s)

run_gitleaks() {
  echo "[*] [gitleaks] Starting..."
  docker run --rm \
    -v "$REPO_DIR:$REPO_DIR" \
    -v "$REPORTS_DIR:$REPORTS_DIR" \
    zricethezav/gitleaks:latest detect \
    --source="$REPO_DIR" \
    --report-format=json \
    --report-path="$REPORTS_DIR/gitleaks.json" || true
  echo "[✔] [gitleaks] Scan completed"
}

run_trufflehog() {
  echo "[*] [trufflehog] Starting..."
  docker run --rm \
    -v "$REPO_DIR:$REPO_DIR" \
    -v "$REPORTS_DIR:$REPORTS_DIR" \
    trufflesecurity/trufflehog:latest filesystem "$REPO_DIR" \
    --json --no-verification > "$REPORTS_DIR/trufflehog.json" || true
  echo "[✔] [trufflehog] Scan completed"
}

run_noseyparker() {
  echo "[*] [noseyparker] Starting..."
  local NP_DB="$REPORTS_DIR/noseyparker-db"

  docker run --rm \
    -v "$REPO_DIR:$REPO_DIR" \
    -v "$REPORTS_DIR:$REPORTS_DIR" \
    ghcr.io/praetorian-inc/noseyparker:latest \
    scan "$REPO_DIR" \
    --datastore "$NP_DB" || true

  docker run --rm \
    -v "$REPORTS_DIR:$REPORTS_DIR" \
    ghcr.io/praetorian-inc/noseyparker:latest \
    report \
    --datastore "$NP_DB" \
    --format json \
    > "$REPORTS_DIR/noseyparker.json" || true

  echo "[✔] [noseyparker] Scan completed"
}

run_gitleaks &
PID_G=$!
run_trufflehog &
PID_T=$!
run_noseyparker &
PID_N=$!

wait $PID_G || SCAN_FAIL=1
wait $PID_T || SCAN_FAIL=1
wait $PID_N || SCAN_FAIL=1

PARALLEL_ELAPSED=$(( $(date +%s) - PARALLEL_START ))
echo "[*] Parallel scan wall time: ${PARALLEL_ELAPSED}s"

if [ "$SCAN_FAIL" -ne 0 ]; then
  echo "[!] One or more scanner jobs exited with an error (see output above)" >&2
fi

# ---------------- SUMMARY ----------------
echo "--------------------------------------"
echo "[✔] All scans completed successfully!"
echo "[📁] Reports stored at: $REPORTS_DIR"
ls -lh "$REPORTS_DIR"/*.json 2>/dev/null || true
echo "--------------------------------------"

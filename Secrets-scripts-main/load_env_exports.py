#!/usr/bin/env python3
"""Print shell export lines from .env (safe for Jenkins; avoids bash source issues)."""

import shlex
import sys
from pathlib import Path

from dotenv import dotenv_values

ENV_PATH = Path(sys.argv[1] if len(sys.argv) > 1 else "/opt/scripts/.env")

KEYS = (
    "PGHOST",
    "PGPORT",
    "PGUSER",
    "PGDATABASE",
    "DB_PASSWORD",
    "PGPASSWORD",
    "SMTP_HOST",
    "SMTP_PORT",
    "SMTP_USER",
    "SMTP_PASSWORD",
    "SMTP_FROM",
    "ALERT_REMINDER_DAYS",
    "CONFIDENCE_MIN",
    "SEVERITY_MIN",
)


def main() -> None:
    if not ENV_PATH.is_file():
        return
    env = dotenv_values(ENV_PATH)
    for key in KEYS:
        val = env.get(key)
        if val is not None and str(val).strip() != "":
            print(f"export {key}={shlex.quote(str(val))}")
    pw = env.get("DB_PASSWORD") or env.get("PGPASSWORD")
    if pw and not env.get("PGPASSWORD"):
        print(f"export PGPASSWORD={shlex.quote(str(pw))}")


if __name__ == "__main__":
    main()

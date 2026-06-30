"""
Secret status + Gmail alert workflow.

Email recipients (per finding):
  To  — committer_email (who landed the change on the branch)
  CC  — author_email when present, sendable, and different from To
  If committer is missing/noreply: To = author, CC = committer (when sendable)

Status is updated automatically by database.py (scan ingest), not by committers.
RESOLVED when: removed from repo, or validator marks false positive.

Usage:
  python3 workflow.py queue --repo my-repo
  python3 workflow.py send --repo my-repo
  python3 workflow.py send --repo my-repo --dry-run
  python3 workflow.py test-smtp
"""

from __future__ import annotations

import argparse
import contextlib
import html
import logging
import os
import re
import smtplib
import socket
import sys
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Callable, Iterator, Sequence

import psycopg2
from dotenv import load_dotenv

from database import is_git_internal_path, load_config
from validation_thresholds import get_confidence_min, get_severity_min, meets_thresholds

load_dotenv()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger(__name__)

REMINDER_COOLDOWN_DAYS = int(os.environ.get("ALERT_REMINDER_DAYS", "7"))
SKIP_EMAIL_DOMAINS = os.environ.get(
    "SKIP_EMAIL_DOMAINS", "users.noreply.github.com,noreply.github.com"
).lower().split(",")


# ── Email templates (personalized) ────────────────────────────────────────────

SECURITY_TEAM = os.environ.get("SECURITY_TEAM_NAME", "Security team").strip()


_GITHUB_NOREPLY_RE = re.compile(
    r"^\d+\+([^@]+)@users\.noreply\.github\.com$", re.IGNORECASE
)


def _is_noreply_local(local: str) -> bool:
    local = (local or "").strip().lower()
    if not local:
        return True
    if local in ("noreply", "no-reply", "donotreply", "do-not-reply", "mailer-daemon"):
        return True
    return "noreply" in local or "no-reply" in local


def _github_username_from_email(email: str) -> str:
    """Extract GitHub login from users.noreply.github.com address."""
    m = _GITHUB_NOREPLY_RE.match((email or "").strip())
    return m.group(1) if m else ""


def _name_from_email(email: str) -> str:
    """Derive a friendly first name from an email local part."""
    if not email or "@" not in email:
        return "there"
    local_full = email.split("@", 1)[0]
    if _is_noreply_local(local_full.split("+", 1)[0]):
        gh_user = _github_username_from_email(email)
        if gh_user:
            return gh_user
        return "there"
    local = local_full.split("+", 1)[0]
    # e.g. girishj388@gmail.com → Girish (strip digit suffix and trailing username noise)
    stem = re.split(r"\d", local, 1)[0]
    if len(stem) > 5 and stem[-1].lower() not in "aeiou":
        stem = stem[:-1]
    if stem and stem.isalpha():
        name = stem.capitalize()
        if name.lower() != "noreply":
            return name
    local = local.replace(".", " ").replace("_", " ").replace("-", " ")
    parts = [p for p in local.split() if p and not p.isdigit()]
    if not parts:
        return "there"
    name = parts[0].capitalize()
    return "there" if name.lower() == "noreply" else name


def _alert_intro_line(to_role: str) -> str:
    """Opening line matched to why the recipient was chosen."""
    if to_role == "author":
        return "A possible secret was found in code you authored."
    if to_role == "committer":
        return "A possible secret was found in code you committed."
    return "A possible secret was found in a repository associated with your account."


def _is_github_system_committer(email: str) -> bool:
    """GitHub mechanical committer (noreply@github.com), not a person."""
    email = (email or "").strip().lower()
    if email == "noreply@github.com":
        return True
    if email.endswith("@github.com"):
        return _is_noreply_local(email.split("@", 1)[0])
    return False


def _git_person_display_name(git_name: str, email: str = "") -> str | None:
    """Human-readable name for body attribution (never the raw email)."""
    git_name = (git_name or "").strip()
    email = (email or "").strip()

    if git_name and git_name.lower() not in ("noreply", "github"):
        if not _looks_like_username(git_name.split()[0]):
            return git_name
        friendly = _friendly_display_name(git_name, email)
        if friendly:
            return friendly

    friendly = _friendly_display_name(git_name, email)
    if friendly:
        return friendly

    gh_user = _github_username_from_email(email)
    if gh_user:
        return gh_user

    return None


def _committer_display_name(row: dict) -> str | None:
    """
    Name for the Committer line.

    Uses committer_name from git metadata. When GitHub sets committer to
    noreply@github.com (web/UI commits), the real person is usually the author.
    """
    committer_name = (row.get("committer_name") or "").strip()
    committer_email = (row.get("committer_email") or "").strip()
    name = _git_person_display_name(committer_name, committer_email)
    if name:
        return name
    if _is_github_system_committer(committer_email):
        return _git_person_display_name(
            (row.get("author_name") or "").strip(),
            (row.get("author_email") or "").strip(),
        )
    return None


def _git_attribution_line(
    label: str, email: str, git_name: str, row: dict | None = None
) -> str | None:
    """One attribution line for the email body — name only, not email."""
    if label == "Committer" and row is not None:
        display = _committer_display_name(row)
    else:
        if not (email or git_name):
            return None
        display = _git_person_display_name(git_name, email)
    if not display:
        return None
    return f"{label}: {display}"


def resolve_alert_recipients(row: dict) -> tuple[str, list[str], str]:
    """
    Resolve SMTP To/CC from git attribution.

    Returns:
        (to_email, cc_emails, to_role)
        to_role is 'committer' | 'author' | 'unknown'
    """
    committer = (row.get("committer_email") or "").strip()
    author = (row.get("author_email") or "").strip()
    committer_ok = is_sendable_email(committer)
    author_ok = is_sendable_email(author)

    if committer_ok:
        to_email = committer
        to_role = "committer"
        cc = []
        if author_ok and author.lower() != committer.lower():
            cc.append(author)
        return to_email, cc, to_role

    if author_ok:
        to_email = author
        to_role = "author"
        cc = []
        if committer_ok and committer.lower() != author.lower():
            cc.append(committer)
        return to_email, cc, to_role

    notify = (row.get("notify_email") or "").strip()
    if is_sendable_email(notify):
        return notify, [], "notify"
    return "", [], "unknown"


def primary_to_email(row: dict) -> str:
    """To address (committer preferred, else author)."""
    return resolve_alert_recipients(row)[0]


def alert_cc_recipients(row: dict, to_email: str | None = None) -> list[str]:
    """CC the non-To git identity (author when To is committer, and vice versa)."""
    to, cc, _ = resolve_alert_recipients(row)
    if to_email:
        to_l = to_email.strip().lower()
        # Recompute CC if caller passed explicit To
        committer = (row.get("committer_email") or "").strip()
        author = (row.get("author_email") or "").strip()
        cc = []
        if to_l == committer.lower() and is_sendable_email(author) and author.lower() != to_l:
            cc.append(author)
        elif to_l == author.lower() and is_sendable_email(committer) and committer.lower() != to_l:
            cc.append(committer)
        return cc
    return cc


def _looks_like_username(token: str) -> bool:
    """GitHub login / email local part — not a human display name."""
    token = (token or "").strip()
    if not token or " " in token:
        return False
    if re.search(r"\d", token):
        return True
    return token.islower() and len(token) > 2


def _friendly_display_name(git_name: str, email: str = "") -> str | None:
    """
    Prefer a real name from git metadata; avoid greeting with GitHub logins
    (e.g. Girishj388). Fall back to parsing the deliverable email.
    """
    git_name = (git_name or "").strip()
    if git_name and git_name.lower() not in ("noreply", "github"):
        first = git_name.split()[0]
        if not _looks_like_username(first):
            return first if first[0].isupper() else first.capitalize()

    if email and is_sendable_email(email):
        from_email = _name_from_email(email)
        if from_email != "there":
            return from_email

    if git_name:
        first = git_name.split()[0]
        stem = re.sub(r"\d+$", "", first)
        if len(stem) > 5 and stem[-1].lower() not in "aeiou":
            stem = stem[:-1]
        if stem and stem.isalpha():
            return stem.capitalize()
    return None


def _git_display_first_name(name: str, email: str = "") -> str | None:
    return _friendly_display_name(name, email)


def recipient_display_name(row: dict) -> str:
    """First name for To recipient — real name, not GitHub username."""
    to_email, _, to_role = resolve_alert_recipients(row)

    if to_role == "committer":
        git_name = row.get("committer_name") or ""
        role_email = row.get("committer_email") or ""
    elif to_role == "author":
        git_name = row.get("author_name") or ""
        role_email = row.get("author_email") or ""
    else:
        git_name = (row.get("author_name") or "") or (row.get("committer_name") or "")
        role_email = (row.get("author_email") or "") or (row.get("committer_email") or "")

    friendly = _friendly_display_name(git_name, to_email or role_email)
    if friendly:
        return friendly

    if to_email and is_sendable_email(to_email):
        return _name_from_email(to_email)
    return "there"


def _short_commit(row: dict) -> str:
    h = (row.get("commit_hash") or "").strip()
    return h[:7] if len(h) >= 7 else h


def _personalized_context(row: dict) -> dict:
    """Shared strings for plain + HTML templates."""
    name = recipient_display_name(row)
    repo = (row.get("repo_name") or "your repository").strip()
    branch = (row.get("branch_name") or "main").strip() or "main"
    rel = _relative_repo_path(
        row.get("file_path") or "", row.get("repo_name") or ""
    )
    file_label = rel or (row.get("file_path") or "the flagged file")
    line = row.get("line_number") or "?"
    commit = _short_commit(row)
    commit_phrase = f" (commit {commit})" if commit else ""
    to_email, cc_list, role = resolve_alert_recipients(row)
    if role == "committer":
        role_line = (
            "You are receiving this because you are the committer who "
            "applied this change to the branch."
        )
    elif role == "author":
        role_line = (
            "You are receiving this because you are the author who "
            "wrote this change."
        )
    elif role == "notify":
        role_line = (
            "You are receiving this as the configured notification contact "
            "for this finding."
        )
    else:
        role_line = (
            "You are receiving this as the primary contact for this finding."
        )
    return {
        "name": name,
        "repo": repo,
        "branch": branch,
        "file_label": file_label,
        "line": line,
        "commit_phrase": commit_phrase,
        "greeting": f"Hi {name},",
        "role_line": role_line,
        "to_email": to_email,
        "cc_emails": cc_list,
        "to_role": role,
    }


def build_alert_subject(row: dict, alert_type: str = "initial") -> str:
    ctx = _personalized_context(row)
    kind = (row.get("secret_kind") or row.get("secret_type") or "secret").strip()
    if alert_type == "reminder":
        return (
            f"{ctx['name']}, reminder: please fix a possible {kind} "
            f"in {ctx['repo']}"
        )
    return (
        f"{ctx['name']}, action required: possible {kind} "
        f"in {ctx['repo']}"
    )


_VERDICT_LABELS: dict[str, str] = {
    "HUMAN_REVIEW_REQUIRED": "Needs human review",
    "true_positive": "Likely true positive",
    "false_positive": "Likely false positive",
    "VALID_CANDIDATE": "Valid candidate",
    "FALSE_POSITIVE": "False positive",
    "Need_Human_Review": "Needs human review",
    "needs_human_review": "Needs human review",
    "likely_false_positive": "Likely false positive",
    "inconclusive": "Needs human review",
    "escalate": "Valid candidate",
}


def _verdict_display(row: dict) -> str:
    """Human-readable verdict for alert emails (DB verdict_legacy or verdict)."""
    raw = (row.get("verdict_legacy") or row.get("verdict") or "").strip()
    if not raw:
        return "Pending review"
    return _VERDICT_LABELS.get(raw, raw.replace("_", " ").title())


def build_alert_body(row: dict, alert_type: str = "initial") -> str:
    """Plain-text alert email."""
    ctx = _personalized_context(row)
    location = github_line_url(row)
    rule = (row.get("secret_type") or row.get("secret_kind") or "").strip()
    verdict = _verdict_display(row)
    status = (row.get("secret_status") or "OPEN").strip()
    committer = (row.get("committer_email") or "").strip()
    author = (row.get("author_email") or "").strip()
    to_email = ctx["to_email"]
    cc_emails = ctx.get("cc_emails") or []

    lines = [ctx["greeting"], ""]

    if alert_type == "reminder":
        last = row.get("last_sent_at")
        when = f" on {last}" if last else ""
        lines.extend([
            f"This is a follow-up{when}. A possible secret is still detected in",
            f"{ctx['repo']} (status: {status}).",
            "",
        ])
    else:
        lines.append(_alert_intro_line(ctx.get("to_role") or ""))
        lines.append("")

    lines.append(f"Repository: {ctx['repo']}")
    lines.append(f"Location: {location}")
    if rule:
        lines.append(f"Secret type: {rule}")
    lines.append(f"Verdict: {verdict}")
    if row.get("reasoning"):
        lines.append(f"Reasoning: {row['reasoning'].strip()}")

    evidence = _format_evidence(row.get("evidence"))
    if evidence:
        lines.append("Evidence:")
        for item in evidence[:5]:
            lines.append(f"  - {item}")

    for label, email, git_name in (
        ("Committer", committer, (row.get("committer_name") or "")),
        ("Author", author, (row.get("author_name") or "")),
    ):
        line = _git_attribution_line(label, email, git_name, row)
        if line:
            lines.append(line)

    lines.extend([
        "",
        "Please remove the secret from the repository and rotate any exposed "
        "credentials if applicable.",
        "",
        "You do not need to reply to this email. The next scan will automatically "
        "mark this finding resolved when it is no longer detected.",
        "",
        "Do not include the secret value in any email reply.",
        "",
        f"— {SECURITY_TEAM}",
    ])
    return "\n".join(lines)


_ALERT_EMAIL_CSS = """
  body, table, td { -webkit-text-size-adjust: 100%; -ms-text-size-adjust: 100%; }
  table, td { mso-table-lspace: 0; mso-table-rspace: 0; }
  img { border: 0; height: auto; line-height: 100%; outline: none; text-decoration: none; }
  body {
    margin: 0 !important;
    padding: 0 !important;
    width: 100% !important;
    background-color: #f1f5f9;
  }
  .email-body {
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    font-size: 15px;
    line-height: 1.5;
    color: #1e293b;
  }
  .email-container {
    width: 100% !important;
    max-width: 640px;
  }
  .email-content {
    background-color: #ffffff;
    padding: 32px 28px;
    border-radius: 8px;
  }
  .email-header {
    border-bottom: 3px solid #dc2626;
    padding-bottom: 12px;
    margin-bottom: 20px;
  }
  .email-title {
    margin: 0;
    font-size: 20px;
    line-height: 1.3;
    color: #0f172a;
  }
  .email-subtitle {
    margin: 6px 0 0;
    color: #64748b;
    font-size: 13px;
  }
  .greeting {
    margin: 0 0 8px;
    font-size: 17px;
    color: #0f172a;
  }
  .field {
    margin: 8px 0;
    word-wrap: break-word;
    overflow-wrap: break-word;
  }
  .location-link {
    color: #2563eb;
    word-break: break-all;
  }
  .reminder-banner {
    margin: 0 0 16px;
    color: #92400e;
    background: #fffbeb;
    padding: 12px 14px;
    border-radius: 6px;
    border-left: 4px solid #f59e0b;
    word-wrap: break-word;
  }
  .evidence-list {
    margin: 0 0 12px;
    padding-left: 20px;
  }
  .people-line { margin: 4px 0; word-break: break-all; }
  .footer-note { margin: 12px 0 0; font-size: 13px; color: #64748b; }
  .footer-auto { margin: 0; font-size: 12px; color: #94a3b8; }
  @media only screen and (max-width: 600px) {
    .email-content { padding: 20px 16px !important; border-radius: 0 !important; }
    .email-title { font-size: 18px !important; }
    .greeting { font-size: 16px !important; }
    .field, .people-line { font-size: 14px !important; }
    .reminder-banner { padding: 10px 12px !important; font-size: 14px !important; }
  }
  @media only screen and (min-width: 601px) {
    .email-content { box-shadow: 0 1px 3px rgba(15, 23, 42, 0.08); }
  }
"""


def build_alert_body_html(row: dict, alert_type: str = "initial") -> str:
    """HTML alternative for mail clients that support rich formatting."""
    ctx = _personalized_context(row)
    name = html.escape(ctx["name"])
    repo = html.escape(ctx["repo"])
    location = html.escape(github_line_url(row))
    location_href = html.escape(github_line_url(row), quote=True)
    rule = html.escape(
        (row.get("secret_type") or row.get("secret_kind") or "").strip()
    )
    verdict = html.escape(_verdict_display(row))
    status = html.escape((row.get("secret_status") or "OPEN").strip())
    reasoning = html.escape((row.get("reasoning") or "").strip())
    committer = html.escape((row.get("committer_email") or "").strip())
    author = html.escape((row.get("author_email") or "").strip())
    to_email = html.escape(ctx["to_email"])
    cc_emails = ctx.get("cc_emails") or []
    team = html.escape(SECURITY_TEAM)

    if alert_type == "reminder":
        last = row.get("last_sent_at")
        when = html.escape(f" on {last}") if last else ""
        intro = f"""
        <p class="greeting" style="margin:0 0 8px;font-size:17px;color:#0f172a;">
          <strong>Hi {name},</strong></p>
        <p class="reminder-banner" style="margin:0 0 16px;color:#92400e;background:#fffbeb;
           padding:12px 14px;border-radius:6px;border-left:4px solid #f59e0b;">
          Follow-up{when}: a possible secret is still detected in <strong>{repo}</strong>
          (<code>{status}</code>).
        </p>
        """
    else:
        intro_line = html.escape(_alert_intro_line(ctx.get("to_role") or ""))
        intro = f"""
        <p class="greeting" style="margin:0 0 8px;font-size:17px;color:#0f172a;">
          <strong>Hi {name},</strong></p>
        <p class="field" style="margin:0 0 16px;">{intro_line}</p>
        """

    evidence_block = ""
    evidence = _format_evidence(row.get("evidence"))
    if evidence:
        items = "".join(
            f"<li style='margin:4px 0;'>{html.escape(str(item))}</li>"
            for item in evidence[:5]
        )
        evidence_block = f"""
        <p class="field" style="margin:12px 0 4px;"><strong>Evidence:</strong></p>
        <ul class="evidence-list" style="margin:0 0 12px;padding-left:20px;">{items}</ul>
        """

    reasoning_block = ""
    if reasoning:
        reasoning_block = (
            f'<p class="field" style="margin:8px 0;">'
            f"<strong>Reasoning:</strong> {reasoning}</p>"
        )

    rule_block = ""
    if rule:
        rule_block = (
            f'<p class="field" style="margin:8px 0;">'
            f"<strong>Secret type:</strong> {rule}</p>"
        )

    people_block = ""
    for label, email, git_name in (
        ("Committer", (row.get("committer_email") or ""), (row.get("committer_name") or "")),
        ("Author", (row.get("author_email") or ""), (row.get("author_name") or "")),
    ):
        attr_line = _git_attribution_line(label, email, git_name, row)
        if attr_line:
            # attr_line is plain text "Label: Name" — escape for HTML
            label_esc, _, name_part = attr_line.partition(": ")
            people_block += (
                f'<p class="people-line" style="margin:4px 0;">'
                f"<strong>{html.escape(label_esc)}:</strong> "
                f"{html.escape(name_part)}</p>"
            )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta http-equiv="X-UA-Compatible" content="IE=edge">
  <meta name="x-apple-disable-message-reformatting">
  <meta name="format-detection" content="telephone=no,address=no,email=no,date=no,url=no">
  <title>Secret scan alert</title>
  <style type="text/css">{_ALERT_EMAIL_CSS}</style>
</head>
<body class="email-body" style="margin:0;padding:0;width:100%;background-color:#f1f5f9;">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"
         style="width:100%;background-color:#f1f5f9;">
    <tr>
      <td align="center" style="padding:16px 8px;">
        <table role="presentation" class="email-container" width="100%" cellpadding="0"
               cellspacing="0" border="0"
               style="width:100%;max-width:640px;margin:0 auto;">
          <tr>
            <td class="email-content"
                style="background-color:#ffffff;padding:32px 28px;border-radius:8px;
                       font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;
                       font-size:15px;line-height:1.5;color:#1e293b;">
              <div class="email-header"
                   style="border-bottom:3px solid #dc2626;padding-bottom:12px;margin-bottom:20px;">
                <h1 class="email-title" style="margin:0;font-size:20px;color:#0f172a;">
                  Secret scan alert</h1>
                <p class="email-subtitle" style="margin:6px 0 0;color:#64748b;font-size:13px;">
                  {team}</p>
              </div>
              {intro}
              <p class="field" style="margin:8px 0;"><strong>Repository:</strong> {repo}</p>
              <p class="field" style="margin:8px 0;"><strong>Location:</strong>
                <a class="location-link" href="{location_href}"
                   style="color:#2563eb;word-break:break-all;">{location}</a></p>
              {rule_block}
              <p class="field" style="margin:8px 0;"><strong>Verdict:</strong> {verdict}</p>
              {reasoning_block}
              {evidence_block}
              {people_block}
              <p class="field" style="margin:20px 0 0;">
                Please remove the secret from the repository and rotate any exposed
                credentials if applicable.
              </p>
              <p class="field" style="margin:12px 0;">
                You do not need to reply to this email. The next scan will automatically
                mark this finding resolved when it is no longer detected.
              </p>
              <p class="footer-note" style="margin:12px 0 0;font-size:13px;color:#64748b;">
                Do not include the secret value in any email reply.
              </p>
              <hr style="border:none;border-top:1px solid #e2e8f0;margin:24px 0;">
              <p class="footer-auto" style="margin:0;font-size:12px;color:#94a3b8;">
                {team}</p>
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>"""


# ── Helpers ───────────────────────────────────────────────────────────────────

def is_sendable_email(email: str) -> bool:
    email = (email or "").strip().lower()
    if not email or "@" not in email:
        return False
    local, domain = email.split("@", 1)
    skip_domains = {d.strip() for d in SKIP_EMAIL_DOMAINS if d.strip()}
    if domain in skip_domains or "noreply" in domain:
        return False
    if _is_noreply_local(local.split("+", 1)[0]):
        return False
    return True


def _relative_repo_path(file_path: str, repo_name: str) -> str:
    path = (file_path or "").replace("\\", "/")
    if not path:
        return ""
    for marker in (f"/{repo_name}/", f"/repos/{repo_name}/"):
        if marker in path:
            return path.split(marker, 1)[1]
    return path.lstrip("/")


def github_line_url(row: dict) -> str:
    line = row.get("line_number") or 1
    repo_url = (row.get("repo_url") or "").rstrip("/")
    if repo_url and "github.com" in repo_url:
        branch = (row.get("branch_name") or "main").strip() or "main"
        rel = _relative_repo_path(row.get("file_path") or "", row.get("repo_name") or "")
        if rel:
            return f"{repo_url}/blob/{branch}/{rel}#L{line}"
    source = (row.get("source_url") or "").strip()
    if source and "github.com" in source:
        base = source.split("#", 1)[0]
        return f"{base}#L{line}"
    return f"{row.get('file_path', '')}:{line}"


def _format_evidence(evidence: object) -> list[str]:
    if not evidence:
        return []
    if isinstance(evidence, str):
        return [evidence]
    if isinstance(evidence, Sequence):
        return [str(item) for item in evidence if item]
    return [str(evidence)]


def _recipient_role(row: dict, to_email: str | None = None) -> str:
    """Return 'committer', 'author', or 'unknown' for logging."""
    resolved_to, _, role = resolve_alert_recipients(row)
    if to_email and to_email.strip().lower() != resolved_to.strip().lower():
        return "unknown"
    return role


def _smtp_timeout() -> int:
    return int(os.environ.get("SMTP_TIMEOUT", "60"))


def _smtp_use_ssl(port: int) -> bool:
    raw = os.environ.get("SMTP_USE_SSL", "").strip().lower()
    if raw in ("1", "true", "yes", "ssl"):
        return True
    if raw in ("0", "false", "no"):
        return False
    return port == 465


def smtp_config() -> dict | None:
    host = os.environ.get("SMTP_HOST", "").strip()
    if not host:
        return None
    port = int(os.environ.get("SMTP_PORT", "465"))
    user = os.environ.get("SMTP_USER", "").strip()
    return {
        "host": host,
        "port": port,
        "user": user,
        "password": os.environ.get("SMTP_PASSWORD", ""),
        "from_addr": os.environ.get("SMTP_FROM", user or "secrets-scanner@localhost"),
        "use_ssl": _smtp_use_ssl(port),
        "timeout": _smtp_timeout(),
    }


def _require_smtp_credentials(cfg: dict) -> None:
    if not cfg.get("user") or not cfg.get("password"):
        raise ValueError(
            "SMTP_USER and SMTP_PASSWORD must be set in /opt/scripts/.env"
        )


@contextlib.contextmanager
def smtp_connection(cfg: dict) -> Iterator[smtplib.SMTP]:
    host, port = cfg["host"], cfg["port"]
    timeout = cfg["timeout"]
    if cfg["use_ssl"]:
        server: smtplib.SMTP = smtplib.SMTP_SSL(host, port, timeout=timeout)
    else:
        server = smtplib.SMTP(host, port, timeout=timeout)
    try:
        server.ehlo()
        if not cfg["use_ssl"] and port != 25:
            server.starttls()
            server.ehlo()
        _require_smtp_credentials(cfg)
        server.login(cfg["user"], cfg["password"])
        yield server
    finally:
        try:
            server.quit()
        except smtplib.SMTPException:
            server.close()


def send_email(
    to: str,
    subject: str,
    body: str,
    *,
    cc: Sequence[str] | None = None,
    body_html: str | None = None,
    server: smtplib.SMTP | None = None,
    cfg: dict | None = None,
) -> str:
    cfg = cfg if cfg is not None else smtp_config()
    cc_list = [a for a in (cc or []) if a and is_sendable_email(a)]
    if not cfg:
        cc_note = f" cc={cc_list}" if cc_list else ""
        logger.info("SMTP_HOST not set — dry-run to=%s%s subject=%s", to, cc_note, subject)
        logger.debug("Body:\n%s", body)
        return f"dry-run-{to}"

    if body_html:
        msg: MIMEText | MIMEMultipart = MIMEMultipart("alternative")
        msg.attach(MIMEText(body, "plain", "utf-8"))
        msg.attach(MIMEText(body_html, "html", "utf-8"))
    else:
        msg = MIMEText(body, "plain", "utf-8")

    msg["Subject"] = subject
    msg["From"] = cfg["from_addr"]
    msg["To"] = to
    if cc_list:
        msg["Cc"] = ", ".join(cc_list)

    # Deliver to To + Cc (required for some SMTP servers)
    all_rcpt = [to] + [a for a in cc_list if a.lower() != to.lower()]
    if server is not None:
        server.send_message(msg, to_addrs=all_rcpt)
    else:
        with smtp_connection(cfg) as conn:
            conn.send_message(msg, to_addrs=all_rcpt)

    if cc_list:
        logger.info("Sent email to=%s cc=%s via %s", to, cc_list, cfg["host"])
    else:
        logger.info("Sent email to=%s via %s", to, cfg["host"])
    return f"smtp-{to}"


def _gmail_ssl_fallback_cfg(cfg: dict) -> dict | None:
    if cfg["host"] != "smtp.gmail.com" or cfg["port"] == 465:
        return None
    return {**cfg, "port": 465, "use_ssl": True}


def _try_smtp_session(cfg: dict) -> None:
    host, port = cfg["host"], cfg["port"]
    mode = "SSL" if cfg["use_ssl"] else "STARTTLS" if port != 25 else "plain"
    print(f"SMTP: {host}:{port} ({mode}) timeout={cfg['timeout']}s")

    with socket.create_connection((host, port), timeout=cfg["timeout"]):
        print(f"  TCP connect to {host}:{port} — OK")

    with smtp_connection(cfg) as server:
        print(f"  EHLO/login — OK ({server.ehlo_resp!r})")


def test_smtp_connection() -> None:
    cfg = smtp_config()
    if not cfg:
        print("SMTP_HOST is not set in environment / .env", file=sys.stderr)
        sys.exit(1)

    try:
        _try_smtp_session(cfg)
    except OSError as exc:
        print(f"  TCP connect — FAILED: {exc}", file=sys.stderr)
        print(
            "  Hint: outbound SMTP may be blocked. For Gmail use "
            "SMTP_PORT=465 and SMTP_USE_SSL=true.",
            file=sys.stderr,
        )
        sys.exit(1)
    except Exception as exc:
        print(f"  SMTP session — FAILED: {exc}", file=sys.stderr)
        if cfg["use_ssl"] and cfg["port"] == 587:
            print("  Hint: for port 587 use SMTP_USE_SSL=false (STARTTLS).", file=sys.stderr)
        elif not cfg["use_ssl"] and cfg["port"] == 465:
            print("  Hint: for port 465 set SMTP_USE_SSL=true.", file=sys.stderr)

        alt = _gmail_ssl_fallback_cfg(cfg)
        if alt:
            print("  Probing Gmail on port 465 (SSL)...", file=sys.stderr)
            try:
                _try_smtp_session(alt)
            except Exception as alt_exc:
                print(f"  Port 465 also failed: {alt_exc}", file=sys.stderr)
                sys.exit(1)
            print(
                "\n  Port 465 works but your .env uses 587. Update /opt/scripts/.env:\n"
                "    SMTP_PORT=465\n"
                "    SMTP_USE_SSL=true\n",
                file=sys.stderr,
            )
            sys.exit(1)
        sys.exit(1)

    print("SMTP configuration looks good.")


def record_alert(
    cur,
    secret_id: int,
    sent_to: str,
    alert_type: str,
    delivery_status: str,
    *,
    skip_reason: str | None = None,
    message_id: str | None = None,
) -> None:
    cur.execute(
        """
        INSERT INTO secret_alerts (
            secret_id, sent_to, alert_type, delivery_status,
            skip_reason, message_id, sent_at
        )
        VALUES (%s, %s, %s, %s, %s, %s, NOW())
        """,
        (secret_id, sent_to, alert_type, delivery_status, skip_reason, message_id),
    )


def mark_notified(cur, secret_id: int, alert_type: str) -> None:
    cur.execute("SELECT secret_status FROM secrets WHERE id = %s", (secret_id,))
    row = cur.fetchone()
    if row and row[0] == "OPEN":
        cur.execute(
            "SELECT set_secret_status(%s, 'IN_PROGRESS', 'alert_system', %s)",
            (secret_id, f"{alert_type}_alert_sent"),
        )


def fetchall_dicts(cur) -> list[dict]:
    rows = cur.fetchall()
    if not rows:
        return []
    if isinstance(rows[0], dict):
        return [dict(r) for r in rows]
    cols = [d[0] for d in cur.description]
    return [dict(zip(cols, row)) for row in rows]


def fetch_alert_queue(
    cur,
    *,
    reminders: bool = False,
    repo_name: str | None = None,
) -> list[dict]:
    repo_filter = ""
    params: list = []
    if repo_name:
        repo_filter = " AND repo_name = %s"
        params.append(repo_name)

    if reminders:
        cur.execute(
            f"""
            SELECT *
            FROM v_secrets_alert_queue
            WHERE alert_state = 'needs_reminder'{repo_filter}
            ORDER BY last_sent_at ASC NULLS FIRST
            """,
            params,
        )
    else:
        cur.execute(
            f"""
            SELECT *
            FROM v_secrets_alert_queue
            WHERE alert_state = 'needs_initial'
              AND notify_email IS NOT NULL{repo_filter}
            ORDER BY secret_id
            """,
            params,
        )
    rows = fetchall_dicts(cur)
    filtered = []
    for row in rows:
        if not is_sendable_email(primary_to_email(row)):
            continue
        if is_git_internal_path(row.get("file_path") or ""):
            continue
        validation = {
            "ok": True,
            "confidence": row.get("confidence"),
            "risk_score": row.get("risk_score"),
        }
        passes, _reason = meets_thresholds(validation)
        if not passes:
            continue
        filtered.append(row)
    return filtered


def process_alert_row(
    cur,
    row: dict,
    *,
    alert_type: str,
    dry_run: bool,
    mailer: Callable[..., str],
) -> str:
    secret_id = row["secret_id"]
    to_email, cc, to_role = resolve_alert_recipients(row)

    if to_email and not is_sendable_email(to_email):
        if not dry_run:
            record_alert(
                cur, secret_id, to_email, alert_type,
                delivery_status="skipped", skip_reason="non_actionable_email",
            )
        return "skipped"

    if not to_email:
        if not dry_run:
            record_alert(
                cur, secret_id, "unknown", alert_type,
                delivery_status="skipped", skip_reason="no_email",
            )
        return "skipped"

    subject = build_alert_subject(row, alert_type)
    body = build_alert_body(row, alert_type)
    body_html = build_alert_body_html(row, alert_type)

    if dry_run:
        cc_note = f" cc={cc}" if cc else ""
        logger.info(
            "[dry-run] %s alert secret_id=%s to=%s (role=%s)%s subject=%s",
            alert_type, secret_id, to_email, to_role, cc_note, subject,
        )
        return "dry_run"

    try:
        message_id = mailer(
            to_email, subject, body, cc=cc or None, body_html=body_html
        )
        record_alert(cur, secret_id, to_email, alert_type, "sent", message_id=message_id)
        mark_notified(cur, secret_id, alert_type)
        return "sent"
    except Exception as exc:
        logger.error("Alert failed secret_id=%s: %s", secret_id, exc)
        record_alert(
            cur, secret_id, to_email, alert_type, "failed", skip_reason=str(exc)[:500],
        )
        return "failed"


def _dispatch_alerts(
    cur,
    queue: list[dict],
    *,
    alert_type: str,
    dry_run: bool,
    mailer: Callable[..., str],
    stats: dict[str, int],
) -> None:
    for row in queue:
        outcome = process_alert_row(
            cur, row, alert_type=alert_type, dry_run=dry_run, mailer=mailer,
        )
        stats[outcome] = stats.get(outcome, 0) + 1
        if outcome == "failed" and not dry_run:
            logger.error("Aborting remaining alerts after SMTP failure")
            break


def run_send_alerts(
    *,
    dry_run: bool = False,
    reminders: bool = False,
    repo_name: str | None = None,
    mailer: Callable[..., str] | None = None,
) -> dict[str, int]:
    use_default_mailer = mailer is None
    mailer = mailer or send_email
    stats: dict[str, int] = {"sent": 0, "skipped": 0, "failed": 0, "dry_run": 0}
    cfg = smtp_config() if use_default_mailer and not dry_run else None

    conn = psycopg2.connect(**load_config())
    try:
        with conn:
            with conn.cursor() as cur:
                queue = fetch_alert_queue(
                    cur, reminders=reminders, repo_name=repo_name
                )
                alert_type = "reminder" if reminders else "initial"
                scope = f" repo={repo_name}" if repo_name else ""
                logger.info(
                    "Alert thresholds: confidence_min=%s severity_min=%s",
                    get_confidence_min(),
                    get_severity_min(),
                )
                logger.info(
                    "Alert queue (%s%s): %d row(s)", alert_type, scope, len(queue)
                )

                if cfg:
                    with smtp_connection(cfg) as server:
                        bound = (
                            lambda to, sub, body, cc=None, body_html=None: send_email(
                                to, sub, body, cc=cc, body_html=body_html,
                                server=server, cfg=cfg,
                            )
                        )
                        _dispatch_alerts(
                            cur, queue, alert_type=alert_type,
                            dry_run=dry_run, mailer=bound, stats=stats,
                        )
                else:
                    _dispatch_alerts(
                        cur, queue, alert_type=alert_type,
                        dry_run=dry_run, mailer=mailer, stats=stats,
                    )
    finally:
        conn.close()

    return stats


def cmd_queue(args: argparse.Namespace) -> None:
    repo_name = args.repo
    conn = psycopg2.connect(**load_config())
    try:
        with conn.cursor() as cur:
            if repo_name:
                print(f"Filtering queue to repo: {repo_name}")
            for label, reminders in (("initial", False), ("reminder", True)):
                if reminders:
                    rows = fetch_alert_queue(cur, reminders=True, repo_name=repo_name)
                else:
                    sql = """
                        SELECT * FROM v_secrets_alert_queue
                        WHERE alert_state IN ('needs_initial', 'no_email')
                    """
                    params: list = []
                    if repo_name:
                        sql += " AND repo_name = %s"
                        params.append(repo_name)
                    sql += " ORDER BY secret_id"
                    cur.execute(sql, params)
                    rows = fetchall_dicts(cur)
                print(f"\n=== {label} ({len(rows)}) ===")
                for r in rows:
                    to_addr, cc_addrs, to_role = resolve_alert_recipients(r)
                    if not to_addr:
                        to_addr = "NO EMAIL"
                    elif not is_sendable_email(to_addr):
                        to_addr = f"{to_addr} (skipped: noreply)"
                    cc_str = ", ".join(cc_addrs) if cc_addrs else "—"
                    print(
                        f"  id={r['secret_id']} "
                        f"{r.get('repo_name')} "
                        f"{r.get('file_path')}:{r.get('line_number')} "
                        f"→ To={to_addr} ({to_role}) CC={cc_str} "
                        f"[{r.get('alert_state')}] "
                        f"status={r.get('secret_status')}"
                    )
            sql = """
                SELECT alert_state, COUNT(*) AS n
                FROM v_secrets_alert_queue
            """
            params = []
            if repo_name:
                sql += " WHERE repo_name = %s"
                params.append(repo_name)
            sql += " GROUP BY alert_state ORDER BY n DESC"
            cur.execute(sql, params)
            print("\n=== Summary ===")
            for row in fetchall_dicts(cur):
                print(f"  {row['alert_state']}: {row['n']}")
    finally:
        conn.close()


def _add_repo_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--repo",
        default=os.environ.get("REPO_NAME"),
        help="Only this repository (default: REPO_NAME env / all repos)",
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Secret alert workflow")
    sub = parser.add_subparsers(dest="command", required=True)

    p_queue = sub.add_parser("queue", help="List secrets needing alerts")
    _add_repo_arg(p_queue)
    p_queue.set_defaults(func=cmd_queue)

    p_send = sub.add_parser("send", help="Send pending email alerts")
    _add_repo_arg(p_send)
    p_send.add_argument("--dry-run", action="store_true")
    p_send.add_argument("--reminders", action="store_true")

    def _cmd_send(a: argparse.Namespace) -> None:
        stats = run_send_alerts(
            dry_run=a.dry_run, reminders=a.reminders, repo_name=a.repo,
        )
        logger.info("Done: %s", stats)
        if not a.dry_run and stats.get("failed", 0) > 0:
            sys.exit(1)

    p_send.set_defaults(func=_cmd_send)

    p_test = sub.add_parser("test-smtp", help="Check TCP + SMTP login")
    p_test.set_defaults(func=lambda _a: test_smtp_connection())

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()

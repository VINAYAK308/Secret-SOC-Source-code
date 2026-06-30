#!/usr/bin/env python3

import os
import json
import time
import random
import argparse
import requests
from concurrent.futures import ThreadPoolExecutor, as_completed
from dotenv import load_dotenv
from validation_thresholds import (
    annotate_thresholds,
    get_confidence_min,
    get_severity_min,
)

# ---------------- ENV ----------------
load_dotenv()

GROQ_API_KEY = os.getenv("GROQ_API_KEY")
GROQ_MODEL = os.getenv("GROQ_MODEL", "llama-3.1-8b-instant")
GROQ_URL = os.getenv("GROQ_URL", "https://api.groq.com/openai/v1/chat/completions")

if not GROQ_API_KEY:
    raise Exception("GROQ_API_KEY not found in environment")


def _env_int(name: str, default: int, *, minimum: int = 1) -> int:
    raw = os.getenv(name)
    if raw is None or str(raw).strip() == "":
        return default
    try:
        return max(minimum, int(raw))
    except (TypeError, ValueError):
        return default


def get_groq_max_tokens() -> int:
    """Max output tokens per Groq validation call (GROQ_MAX_TOKENS)."""
    return _env_int("GROQ_MAX_TOKENS", 220, minimum=32)


def get_groq_validation_retries() -> int:
    """Retries per finding on rate-limit / transient errors (GROQ_VALIDATION_RETRIES)."""
    return _env_int("GROQ_VALIDATION_RETRIES", 6, minimum=1)


def get_groq_validation_workers() -> int:
    """Parallel Groq workers (GROQ_VALIDATION_WORKERS; use 1 to reduce 429 errors)."""
    return _env_int("GROQ_VALIDATION_WORKERS", 1, minimum=1)


# ---------------- HELPERS ----------------

def load_json(path):
    with open(path, "r") as f:
        return json.load(f)


def save_json(path, data):
    with open(path, "w") as f:
        json.dump(data, f, indent=2)


def normalize_input_shape(data):
    """
    Supports:
      1) {"results": [...]}
      2) [...]
    Returns: (container_dict, findings_list)
    """
    if isinstance(data, dict):
        findings = data.get("results", [])
        if not isinstance(findings, list):
            raise ValueError("'results' must be a list")
        return data, findings

    if isinstance(data, list):
        return {"results": data}, data

    raise ValueError("Input JSON must be either an object or a list")


def extract_json_from_text(text):
    """
    Robust JSON extraction:
      - direct JSON
      - fenced markdown JSON
      - best-effort object substring
    """
    text = (text or "").strip()
    if not text:
        raise ValueError("Empty model response")

    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass

    if text.startswith("```"):
        lines = text.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        candidate = "\n".join(lines).strip()
        try:
            return json.loads(candidate)
        except json.JSONDecodeError:
            pass

    start = text.find("{")
    if start != -1:
        for end in range(len(text), start, -1):
            chunk = text[start:end].strip()
            try:
                return json.loads(chunk)
            except json.JSONDecodeError:
                continue

    raise ValueError(f"Could not parse JSON from response: {text[:400]}")


def backoff_sleep(attempt, cap=20):
    time.sleep(min(2 ** attempt, cap) + random.uniform(0, 0.4))


PATH_SIGNAL_MARKERS = (
    "test", "tests", "spec", "specs", "__tests__", "testing",
    "doc", "docs", "documentation", "example", "examples",
    "demo", "sample", "samples", "mock", "mocks", "fixture",
    "fixtures", "sandbox", "playground", "tutorial",
)

CONTEXT_HINT_PHRASES = (
    "educational purposes",
    "deliberately exposed secrets",
    "for testing only",
    "not a real",
    "placeholder",
    "example only",
    "dummy",
    "fake",
    "do not use in production",
)

SNIPPET_PRESERVE_KEYWORDS = (
    "example", "test", "dummy", "fake", "placeholder", "sample",
    "educational", "demo", "not real", "changeme", "redacted",
)


def _normalize_path(path):
    return str(path or "").replace("\\", "/")


def _path_parts(path):
    return [part for part in _normalize_path(path).strip("/").split("/") if part]


def _is_test_like_path(path):
    lower = _normalize_path(path).lower()
    return any(marker in lower for marker in PATH_SIGNAL_MARKERS)


def _extract_path_signals(path):
    signals = []
    seen = set()
    for part in _path_parts(path):
        lower = part.lower()
        for marker in PATH_SIGNAL_MARKERS:
            if marker in lower and marker not in seen:
                signals.append(part)
                seen.add(marker)
                break
    return signals


def _format_path_for_model(path, max_tail_parts=4):
    parts = _path_parts(path)
    if not parts:
        return path

    signal_parts = _extract_path_signals(path)
    tail_parts = parts[-max_tail_parts:]
    merged = []
    seen = set()
    for part in signal_parts + tail_parts:
        if part not in seen:
            merged.append(part)
            seen.add(part)
    return "/".join(merged)


def _extract_context_hints(context, file_path=None):
    blob = json.dumps(context or {}, ensure_ascii=False).lower()
    if file_path:
        blob += " " + _normalize_path(file_path).lower()

    hints = []
    for phrase in CONTEXT_HINT_PHRASES:
        if phrase in blob:
            hints.append(phrase)

    for marker in PATH_SIGNAL_MARKERS:
        if marker in blob:
            hint = f"path_marker:{marker}"
            if hint not in hints:
                hints.append(hint)

    return hints[:10]


def _trim_text(text, max_len=220):
    text = str(text or "").strip()
    if len(text) <= max_len:
        return text

    lower = text.lower()
    for keyword in SNIPPET_PRESERVE_KEYWORDS:
        idx = lower.find(keyword)
        if idx == -1:
            continue
        start = max(0, idx - 40)
        end = min(len(text), idx + len(keyword) + 80)
        window = text[start:end].strip()
        if len(window) <= max_len:
            prefix = "..." if start > 0 else ""
            suffix = "..." if end < len(text) else ""
            return f"{prefix}{window}{suffix}"

    return text[: max_len - 3] + "..."


def _trim_defined_snippets(snippets, max_items=6):
    if not isinstance(snippets, list):
        return [_trim_text(snippets)] if snippets else []
    return [_trim_text(s) for s in snippets[:max_items]]


def _trim_used_snippets(snippets, max_items=5):
    if not isinstance(snippets, list):
        return []
    trimmed = []
    for entry in snippets[:max_items]:
        if isinstance(entry, dict):
            trimmed.append({
                "line": entry.get("line"),
                "code": _trim_text(entry.get("code")),
            })
        else:
            trimmed.append(_trim_text(entry))
    return trimmed


def _prioritize_used_in(entries, max_items=6):
    valid = [entry for entry in entries if isinstance(entry, dict)]
    if len(valid) <= max_items:
        return valid

    selected = []
    prod_like = [entry for entry in valid if not _is_test_like_path(entry.get("file"))]
    test_like = [entry for entry in valid if _is_test_like_path(entry.get("file"))]

    if prod_like:
        selected.append(prod_like[0])
    if test_like:
        selected.append(test_like[0])

    seen_paths = {_normalize_path(entry.get("file")) for entry in selected}
    for entry in valid:
        if len(selected) >= max_items:
            break
        path = _normalize_path(entry.get("file"))
        if path and path not in seen_paths:
            selected.append(entry)
            seen_paths.add(path)

    return selected[:max_items]


def build_validation_payload(item):
    """
    Build a minimal finding payload for Groq validation.
    Keeps only fields needed for classification, preserves path/context hints,
    and trims large blobs without dropping high-signal evidence.
    """
    if not isinstance(item, dict):
        return {"secret": str(item)}

    full_file = item.get("file")
    context = item.get("context") or {}
    path_signals = _extract_path_signals(full_file)
    context_hints = _extract_context_hints(context, full_file)

    defined_in = []
    for entry in (context.get("defined_in") or [])[:3]:
        if not isinstance(entry, dict):
            continue
        defined_in.append({
            "file": _format_path_for_model(entry.get("file")),
            "code_snippet": _trim_defined_snippets(entry.get("code_snippet")),
        })

    used_in = []
    for entry in _prioritize_used_in(context.get("used_in") or []):
        used_in.append({
            "file": _format_path_for_model(entry.get("file")),
            "lines": (entry.get("lines") or [])[:5],
            "code_snippet": _trim_used_snippets(entry.get("code_snippet")),
        })

    payload = {
        "secret": item.get("secret"),
        "file": _format_path_for_model(full_file),
        "line": item.get("line"),
        "tool": item.get("tool"),
        "rule": item.get("rule"),
        "path_signals": path_signals or None,
        "context_hints": context_hints or None,
        "context": {
            "defined_in": defined_in,
            "used_in": used_in,
        },
    }
    return {k: v for k, v in payload.items() if v is not None}


# Fields required on the finding before calling Groq
REQUIRED_INPUT_FIELDS = ("secret", "file", "line", "tool", "rule")

# Fields the LLM must return explicitly (no defaults) before confidence is accepted
REQUIRED_MODEL_FIELDS = (
    "verdict", "confidence", "risk_score", "secret_kind", "reasoning", "evidence",
)

VALID_VERDICTS = {"VALID_CANDIDATE", "FALSE_POSITIVE", "Need_Human_Review"}


def _field_present(val) -> bool:
    if val is None:
        return False
    if isinstance(val, str) and not val.strip():
        return False
    if isinstance(val, list) and len(val) == 0:
        return False
    return True


def check_finding_input(item):
    """
    Verify finding has all parameters needed for validation.
    Returns (ok, missing_fields, payload).
    """
    if not isinstance(item, dict):
        return False, list(REQUIRED_INPUT_FIELDS), None

    missing = [f for f in REQUIRED_INPUT_FIELDS if not _field_present(item.get(f))]
    if missing:
        return False, missing, None

    try:
        if int(item.get("line")) < 1:
            if "line" not in missing:
                missing.append("line")
    except (TypeError, ValueError):
        if "line" not in missing:
            missing.append("line")

    if missing:
        return False, missing, None

    return True, [], build_validation_payload(item)


def check_model_response(parsed):
    """
    Verify Groq returned every required field with valid types/ranges.
    Confidence is only accepted when this check passes.
    Returns (ok, missing_fields, validation_errors).
    """
    if not isinstance(parsed, dict):
        return False, list(REQUIRED_MODEL_FIELDS), ["Model output is not a JSON object"]

    missing = [f for f in REQUIRED_MODEL_FIELDS if not _field_present(parsed.get(f))]
    errors = []

    verdict = str(parsed.get("verdict", "")).strip()
    if "verdict" not in missing and verdict not in VALID_VERDICTS:
        errors.append(f"invalid verdict: {verdict!r}")

    if "confidence" not in missing:
        try:
            confidence = float(parsed.get("confidence"))
            if not (0.0 <= confidence <= 1.0):
                errors.append("confidence must be between 0.0 and 1.0")
        except (TypeError, ValueError):
            errors.append("confidence is not a valid number")

    if "risk_score" not in missing:
        try:
            risk = int(parsed.get("risk_score"))
            if not (1 <= risk <= 10):
                errors.append("risk_score must be an integer between 1 and 10")
        except (TypeError, ValueError):
            errors.append("risk_score is not a valid integer")

    if "evidence" not in missing and not isinstance(parsed.get("evidence"), list):
        errors.append("evidence must be a JSON array")

    return len(missing) == 0 and len(errors) == 0, missing, errors


def to_legacy_verdict(v):
    """
    Legacy mapping:
      VALID_CANDIDATE -> true_positive
      FALSE_POSITIVE -> false_positive
      Need_Human_Review -> HUMAN_REVIEW_REQUIRED
    """
    if v == "VALID_CANDIDATE":
        return "true_positive"
    if v == "FALSE_POSITIVE":
        return "false_positive"
    return "HUMAN_REVIEW_REQUIRED"


def normalize_model_output(parsed):
    if not isinstance(parsed, dict):
        return {"ok": False, "error": "Model output JSON is not an object"}

    complete, missing, errors = check_model_response(parsed)
    if not complete:
        return {
            "ok": False,
            "error": "Incomplete or invalid model response",
            "missing_fields": missing,
            "validation_errors": errors,
        }

    verdict = str(parsed.get("verdict")).strip()
    confidence = max(0.0, min(1.0, float(parsed.get("confidence"))))
    risk_score = max(1, min(10, int(parsed.get("risk_score"))))

    evidence = parsed.get("evidence", [])
    if not isinstance(evidence, list):
        evidence = [str(evidence)]

    return {
        "ok": True,
        "verdict": verdict,
        "verdict_legacy": to_legacy_verdict(verdict),
        "confidence": confidence,
        "risk_score": risk_score,
        "secret_kind": str(parsed.get("secret_kind")).strip(),
        "reasoning": str(parsed.get("reasoning", parsed.get("rationale", ""))).strip(),
        "evidence": [str(x) for x in evidence[:5]],
    }


def apply_deterministic_overrides(item, validation):
    """
    Post-process model output with deterministic rules to reduce obvious misclassification.
    """
    if not isinstance(validation, dict):
        return validation
    if validation.get("ok") is not True:
        return validation

    secret = str(item.get("secret", "") or "")
    secret_upper = secret.upper()

    validation.setdefault("verdict", "Need_Human_Review")
    validation.setdefault("verdict_legacy", "HUMAN_REVIEW_REQUIRED")
    validation.setdefault("confidence", 0.5)
    validation.setdefault("risk_score", 5)
    validation.setdefault("secret_kind", "unknown")
    validation.setdefault("evidence", [])

    if not isinstance(validation["evidence"], list):
        validation["evidence"] = [str(validation["evidence"])]

    # Rule 1: placeholder markers
    placeholder_markers = [
        "EXAMPLE", "YOUR_API_KEY", "DUMMY", "FAKE", "REDACTED",
        "CHANGEME", "PLACEHOLDER", "TESTKEY", "SAMPLE"
    ]
    if any(marker in secret_upper for marker in placeholder_markers):
        validation["verdict"] = "Need_Human_Review"
        validation["risk_score"] = min(int(validation.get("risk_score", 5)), 5)
        validation["confidence"] = min(float(validation.get("confidence", 0.5)), 0.7)
        validation["evidence"].append("Deterministic override: placeholder marker detected")

    # Rule 2: known test patterns (substring-based to catch prefixed strings)
    if "sk_test_" in secret:
        validation["verdict"] = "Need_Human_Review"
        validation["secret_kind"] = "stripe_test_key"
        validation["risk_score"] = min(int(validation.get("risk_score", 5)), 5)
        validation["evidence"].append("Deterministic override: sk_test_ indicates test credential")

    # Rule 3: educational/demo context hints
    context_blob = json.dumps(item.get("context", {})).lower()
    if ("educational purposes" in context_blob) or ("deliberately exposed secrets" in context_blob):
        if validation.get("verdict") == "VALID_CANDIDATE":
            validation["verdict"] = "Need_Human_Review"
        validation["risk_score"] = min(int(validation.get("risk_score", 5)), 6)
        validation["evidence"].append("Deterministic override: educational/demo context detected")

    # Rule 4: improve secret_kind taxonomy (substring-based)
    if "sk_test_" in secret:
        validation["secret_kind"] = "stripe_test_key"
    elif "sk_live_" in secret:
        validation["secret_kind"] = "stripe_live_key"
    elif "ghp_" in secret:
        validation["secret_kind"] = "github_pat"
    elif secret.startswith("AKIA"):
        validation["secret_kind"] = "aws_access_key_id"
    elif secret.startswith("mongodb://") or secret.startswith("mongodb+srv://"):
        validation["secret_kind"] = "mongodb_uri"
    elif secret.startswith("postgresql://"):
        validation["secret_kind"] = "postgres_uri"
    elif "-----BEGIN" in secret and "PRIVATE KEY-----" in secret:
        validation["secret_kind"] = "private_key"

    # sanitize ranges
    try:
        validation["confidence"] = max(0.0, min(1.0, float(validation.get("confidence", 0.5))))
    except Exception:
        validation["confidence"] = 0.5

    try:
        validation["risk_score"] = max(1, min(10, int(validation.get("risk_score", 5))))
    except Exception:
        validation["risk_score"] = 5

    # keep legacy verdict in sync
    validation["verdict_legacy"] = to_legacy_verdict(validation.get("verdict", "Need_Human_Review"))
    return validation


def build_system_prompt(validation_input, confidence_min, severity_min):
    """System message: analyst instructions + finding input parameters."""
    validation_input_json = json.dumps(validation_input, indent=2)
    return f"""Role: You are a Senior Security Analyst specializing in Secret Detection and False Positive Reduction.

Task:
Evaluate one candidate secret finding and determine whether it is likely a real actionable credential, a benign false positive, or ambiguous.

Pipeline thresholds (from .env: CONFIDENCE_MIN, SEVERITY_MIN):
- confidence_min: {confidence_min}
- severity_min: {severity_min}

Evaluation Criteria:
1) Realism: Does the string resemble a real credential (length, entropy, provider-specific format/prefix)?
2) Context: Where is it found (prod code, test, docs, examples, demo repo)?
3) Placeholder Patterns: Is it dummy text (YOUR_API_KEY, EXAMPLE, TEST, DUMMY, FAKE, REDACTED, 123456, foo, bar)?
4) Variable Naming: Does naming imply production vs example/test (e.g., stripe_prod_key vs test_key)?
5) Usage Signal: Is it actually used in executable runtime paths?
6) Activity Inference: Do not assume active just because it is present.
7) Path Signals / Context Hints: Treat `path_signals` and `context_hints` as high-priority evidence for test, docs, demo, or example files.

Classification Mapping:
- VALID_CANDIDATE: likely genuine credential pattern and potentially actionable.
- FALSE_POSITIVE: clearly dummy/example/non-secret match.
- Need_Human_Review: ambiguous; cannot confidently classify.

Return ONLY strict JSON with this schema:
{{
  "ok": true,
  "verdict": "VALID_CANDIDATE|FALSE_POSITIVE|Need_Human_Review",
  "confidence": 0.0,
  "risk_score": 1,
  "secret_kind": "string",
  "reasoning": "brief explanation",
  "evidence": ["point 1", "point 2"]
}}

Rules:
- ALL schema fields are required — do not omit any field.
- confidence must be 0.0 to 1.0 (required; reflects how certain you are in the verdict)
- risk_score must be integer 1 to 10 (required)
- evidence must be a non-empty JSON array (required)
- reasoning must be a non-empty string (required)
- secret_kind must be a non-empty string (required)
- If placeholder/demo/test signals exist, prefer FALSE_POSITIVE or Need_Human_Review (not VALID_CANDIDATE).
- Presence in code alone is insufficient to mark active.
- If uncertain, choose Need_Human_Review.
- No markdown, no extra text, JSON only.

Finding under review:
{validation_input_json}"""


def build_user_prompt():
    return (
        "Evaluate the finding provided in the system instructions. "
        "Return only valid JSON matching the required schema."
    )


def call_groq(item, retries=6, max_tokens=220):
    input_ok, input_missing, validation_input = check_finding_input(item)
    if not input_ok:
        return {
            "ok": False,
            "error": "Finding missing required input fields for validation",
            "missing_fields": input_missing,
        }

    system_prompt = build_system_prompt(
        validation_input,
        confidence_min=get_confidence_min(),
        severity_min=get_severity_min(),
    )
    user_prompt = build_user_prompt()

    headers = {
        "Authorization": f"Bearer {GROQ_API_KEY}",
        "Content-Type": "application/json",
    }

    payload = {
        "model": GROQ_MODEL,
        "temperature": 0,
        "max_tokens": max_tokens,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    }

    last_error = None

    for attempt in range(retries):
        try:
            res = requests.post(GROQ_URL, headers=headers, json=payload, timeout=90)

            if res.status_code in (429, 500, 502, 503, 504):
                last_error = {
                    "type": "http_retryable",
                    "status_code": res.status_code,
                    "response_snippet": (res.text or "")[:700],
                    "attempt": attempt + 1,
                }
                if attempt < retries - 1:
                    backoff_sleep(attempt)
                    continue
                return {"ok": False, "error": f"HTTP {res.status_code} after retries", "details": last_error}

            if res.status_code in (400, 401, 403, 404):
                return {
                    "ok": False,
                    "error": f"HTTP {res.status_code}",
                    "details": {
                        "status_code": res.status_code,
                        "response_snippet": (res.text or "")[:900],
                        "groq_model": GROQ_MODEL,
                    },
                }

            res.raise_for_status()
            body = res.json()
            text = body["choices"][0]["message"]["content"]
            parsed = extract_json_from_text(text)
            return normalize_model_output(parsed)

        except requests.exceptions.Timeout as e:
            last_error = {"type": "timeout", "message": str(e), "attempt": attempt + 1}
            if attempt < retries - 1:
                backoff_sleep(attempt)
                continue
            return {"ok": False, "error": "Timeout after retries", "details": last_error}

        except requests.exceptions.RequestException as e:
            last_error = {"type": "request_exception", "message": str(e), "attempt": attempt + 1}
            if attempt < retries - 1:
                backoff_sleep(attempt)
                continue
            return {"ok": False, "error": "Request failed after retries", "details": last_error}

        except Exception as e:
            last_error = {"type": "unexpected_exception", "message": repr(e), "attempt": attempt + 1}
            if attempt < retries - 1:
                backoff_sleep(attempt)
                continue
            return {"ok": False, "error": "Processing failed after retries", "details": last_error}

    return {"ok": False, "error": "Failed after retries", "details": last_error}


def process_findings(findings, workers=1, retries=6, max_tokens=220):
    results = []

    def validate_one(item):
        v = call_groq(item, retries=retries, max_tokens=max_tokens)
        return apply_deterministic_overrides(item, v)

    with ThreadPoolExecutor(max_workers=max(1, workers)) as executor:
        futures = {executor.submit(validate_one, f): f for f in findings}

        for future in as_completed(futures):
            item = futures[future]
            try:
                validation = future.result()
            except Exception as e:
                validation = {
                    "ok": False,
                    "error": "Future execution failed",
                    "details": {"message": repr(e)},
                }

            enriched = dict(item) if isinstance(item, dict) else {"raw_finding": item}
            enriched["validation"] = annotate_thresholds(validation)
            results.append(enriched)

    return results


# ---------------- MAIN ----------------

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("input_json", help="Path to final-analysis.json")
    parser.add_argument("--output", default=None, help="Output file path")
    parser.add_argument("--workers", type=int, default=None,
                        help="Parallel workers (default: GROQ_VALIDATION_WORKERS env or 1)")
    parser.add_argument("--retries", type=int, default=None,
                        help="Retries per finding (default: GROQ_VALIDATION_RETRIES env or 6)")
    parser.add_argument("--max-tokens", type=int, default=None,
                        help="Max output tokens per call (default: GROQ_MAX_TOKENS env or 220)")
    args = parser.parse_args()

    workers = args.workers if args.workers is not None else get_groq_validation_workers()
    retries = args.retries if args.retries is not None else get_groq_validation_retries()
    max_tokens = args.max_tokens if args.max_tokens is not None else get_groq_max_tokens()

    raw_data = load_json(args.input_json)
    data, findings = normalize_input_shape(raw_data)

    print(f"[*] Total findings: {len(findings)}")
    print(f"[*] Provider: Groq | Model: {GROQ_MODEL}")
    print(f"[*] Thresholds: confidence_min={get_confidence_min()} severity_min={get_severity_min()}")
    print(f"[*] Workers={workers} Retries={retries} MaxTokens={max_tokens}")
    print("[*] Running validation...")

    validated = process_findings(
        findings=findings,
        workers=workers,
        retries=retries,
        max_tokens=max_tokens,
    )

    data["results"] = validated

    output_file = args.output or args.input_json.replace("final-analysis.json", "validated-findings.json")
    save_json(output_file, data)

    ok_count = sum(
        1 for r in validated
        if isinstance(r.get("validation"), dict) and r["validation"].get("ok") is True
    )
    fail_count = len(validated) - ok_count
    below_threshold = sum(
        1 for r in validated
        if isinstance(r.get("validation"), dict)
        and r["validation"].get("ok") is True
        and r["validation"].get("meets_thresholds") is False
    )

    print(f"[✔] Validation complete: {output_file}")
    print(f"[*] Stats -> ok: {ok_count}, failed: {fail_count}, below_threshold: {below_threshold}")


if __name__ == "__main__":
    main()

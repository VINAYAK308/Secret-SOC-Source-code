"""Shared confidence and severity thresholds for pipeline filtering."""

import os

from dotenv import load_dotenv

load_dotenv()


def get_confidence_min() -> float:
    """Minimum Groq confidence (0.0–1.0). 0 disables the filter."""
    raw = os.getenv("CONFIDENCE_MIN", "0")
    try:
        value = float(raw)
    except (TypeError, ValueError):
        value = 0.0
    return max(0.0, min(1.0, value))


def get_severity_min() -> int:
    """Minimum risk_score (1–10). 0 disables the filter."""
    raw = os.getenv("SEVERITY_MIN", "0")
    try:
        value = int(raw)
    except (TypeError, ValueError):
        value = 0
    return max(0, min(10, value))


def _validation_numbers(validation: dict) -> tuple[float, int]:
    try:
        confidence = float(validation.get("confidence", 0) or 0)
    except (TypeError, ValueError):
        confidence = 0.0

    try:
        risk_score = int(validation.get("risk_score", 0) or 0)
    except (TypeError, ValueError):
        risk_score = 0

    return confidence, risk_score


def meets_thresholds(
    validation: dict,
    *,
    confidence_min: float | None = None,
    severity_min: int | None = None,
) -> tuple[bool, str | None]:
    """
    Return (passes, skip_reason).
    skip_reason is set when the finding should be skipped for alerts/attribution.
    """
    if not isinstance(validation, dict):
        return False, "missing_validation"

    if validation.get("ok") is not True:
        return False, "validation_failed"

    conf_min = get_confidence_min() if confidence_min is None else confidence_min
    sev_min = get_severity_min() if severity_min is None else severity_min
    confidence, risk_score = _validation_numbers(validation)

    if conf_min > 0 and confidence < conf_min:
        return False, f"confidence_below_min:{confidence:.2f}<{conf_min:.2f}"

    if sev_min > 0 and risk_score < sev_min:
        return False, f"risk_score_below_min:{risk_score}<{sev_min}"

    return True, None


def annotate_thresholds(validation: dict) -> dict:
    """Add meets_thresholds and threshold_skip_reason to a validation dict."""
    if not isinstance(validation, dict):
        return validation

    passes, reason = meets_thresholds(validation)
    validation["meets_thresholds"] = passes
    validation["threshold_skip_reason"] = reason
    return validation

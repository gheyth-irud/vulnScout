"""Minimal CVSS v3.0/v3.1 base-score calculator.

NVD supplies the authoritative base score, but OSV entries often carry only a
CVSS vector. This lets the tool score those entries without a second lookup.
Reference: https://www.first.org/cvss/v3.1/specification-document
"""

from __future__ import annotations

import math

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}

SEVERITY_BANDS: tuple[tuple[str, float], ...] = (
    ("CRITICAL", 9.0),
    ("HIGH", 7.0),
    ("MEDIUM", 4.0),
    ("LOW", 0.1),
)


def parse_vector(vector: str) -> dict[str, str]:
    """Turn ``CVSS:3.1/AV:N/AC:L/...`` into ``{"AV": "N", ...}``."""
    parts = vector.strip().split("/")
    metrics: dict[str, str] = {}
    for part in parts:
        if ":" not in part:
            continue
        key, _, value = part.partition(":")
        if key.upper() == "CVSS":
            continue
        metrics[key.upper()] = value.upper()
    return metrics


def _roundup(value: float) -> float:
    """CVSS rounds up to one decimal place (avoiding float artefacts)."""
    return math.ceil(round(value * 100000) / 10000) / 10


def base_score(vector: str) -> float | None:
    """Return the CVSS v3 base score for a vector, or ``None`` if unusable."""
    m = parse_vector(vector)
    if not m.get("CVSS", "").startswith("3") and "AV" not in m:
        return None

    required = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
    if any(key not in m for key in required):
        return None

    try:
        av = _AV[m["AV"]]
        ac = _AC[m["AC"]]
        ui = _UI[m["UI"]]
        changed = m["S"] == "C"
        pr = (_PR_CHANGED if changed else _PR_UNCHANGED)[m["PR"]]
        c, i, a = (_CIA[m["C"]], _CIA[m["I"]], _CIA[m["A"]])
    except KeyError:
        return None

    exploitability = 8.22 * av * ac * pr * ui
    iss = 1 - ((1 - c) * (1 - i) * (1 - a))

    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss

    if impact <= 0:
        return 0.0
    if changed:
        return _roundup(min(1.08 * (impact + exploitability), 10))
    return _roundup(min(impact + exploitability, 10))


def severity_for(score: float | None) -> str | None:
    """Map a numeric CVSS score to the usual qualitative band."""
    if score is None:
        return None
    for label, floor in SEVERITY_BANDS:
        if score >= floor:
            return label
    return "NONE"


def normalize_severity(label: str | None) -> str | None:
    """Normalise vendor severity labels ("MODERATE" -> "MEDIUM")."""
    if not label:
        return None
    label = label.strip().upper()
    if label == "MODERATE":
        return "MEDIUM"
    if label in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"}:
        return label
    return None

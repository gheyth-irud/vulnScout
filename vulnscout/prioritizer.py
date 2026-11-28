"""Prioritisation: turn raw severity into an explainable business ranking.

score = CVSS x 10 + EPSS x 40 + (KEV ? 30 : 0) + (fix available ? 5 : 0)

The weights are deliberately simple and documented in the README so a reader
can reproduce every ranking by hand.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from .models import PRIORITY_ORDER, Component, Finding, Vulnerability

CVSS_WEIGHT = 10.0
EPSS_WEIGHT = 40.0
KEV_BONUS = 30.0
FIX_BONUS = 5.0

# (minimum score, label) evaluated from the top down
THRESHOLDS: tuple[tuple[float, str], ...] = (
    (110.0, "CRITICAL"),
    (80.0, "HIGH"),
    (50.0, "MEDIUM"),
    (0.0, "LOW"),
)


def score_vulnerability(vulnerability: Vulnerability) -> float:
    cvss = vulnerability.cvss or 0.0
    epss = vulnerability.epss or 0.0
    total = cvss * CVSS_WEIGHT + epss * EPSS_WEIGHT
    if vulnerability.kev:
        total += KEV_BONUS
    if vulnerability.fixed_version:
        total += FIX_BONUS
    return round(total, 1)


def priority_for(score: float) -> str:
    for floor, label in THRESHOLDS:
        if score >= floor:
            return label
    return "LOW"


def prioritize(
    components: Sequence[Component],
    vulnerabilities: dict[str, list[Vulnerability]],
) -> list[Finding]:
    """Build findings for every component/vulnerability pair, worst first."""
    # OSV often reports one issue under several ids (GHSA + CVE), so collapse
    # duplicates per component on the id we display, keeping the worst score.
    unique: dict[tuple[str, str], Finding] = {}
    for component in components:
        for vulnerability in vulnerabilities.get(component.key, []):
            total = score_vulnerability(vulnerability)
            finding = Finding(
                component=component,
                vulnerability=vulnerability,
                score=total,
                priority=priority_for(total),
            )
            key = (component.key, vulnerability.display_id)
            existing = unique.get(key)
            if existing is None or finding.score > existing.score:
                unique[key] = finding

    findings = list(unique.values())
    findings.sort(
        key=lambda finding: (
            PRIORITY_ORDER.index(finding.priority),
            -finding.score,
            finding.component.name.lower(),
            finding.vulnerability.display_id,
        )
    )
    return findings


def meets_minimum(priority: str, minimum: str) -> bool:
    """True when ``priority`` is at least as severe as ``minimum``."""
    if minimum.upper() == "NONE":
        return True
    return PRIORITY_ORDER.index(priority) <= PRIORITY_ORDER.index(minimum.upper())


def summarize(findings: Sequence[Finding], component_count: int) -> dict[str, Any]:
    """Counts and a one-line recommended action for the advisory header."""
    counts = {label: 0 for label in PRIORITY_ORDER}
    affected: set[str] = set()

    for finding in findings:
        counts[finding.priority] = counts.get(finding.priority, 0) + 1
        affected.add(finding.component.key)

    fixable = [
        finding
        for finding in findings
        if finding.vulnerability.fixed_version and finding.priority in {"CRITICAL", "HIGH"}
    ]
    fixable.sort(key=lambda finding: -finding.score)

    if fixable:
        names = _unique_names(fixable)
        action = f"Upgrade {_human_list(names)} as soon as possible."
    elif findings:
        action = (
            "No upgrade path is published for the most severe findings yet; "
            "track them and apply mitigations from the references."
        )
    else:
        action = "No known vulnerabilities were found for the listed components."

    breakdown = ", ".join(
        f"{counts[label]} {label.lower()}" for label in PRIORITY_ORDER if counts[label]
    )

    return {
        "total": len(findings),
        "components": component_count,
        "affected_components": len(affected),
        "counts": counts,
        "breakdown": breakdown,
        "action": action,
        "kev_count": sum(1 for finding in findings if finding.vulnerability.kev),
    }


def _unique_names(findings: Sequence[Finding]) -> list[str]:
    seen: list[str] = []
    for finding in findings:
        if finding.component.name not in seen:
            seen.append(finding.component.name)
    return seen


def _human_list(items: Sequence[str]) -> str:
    if not items:
        return ""
    if len(items) == 1:
        return items[0]
    if len(items) == 2:
        return f"{items[0]} and {items[1]}"
    return ", ".join(items[:-1]) + f" and {items[-1]}"

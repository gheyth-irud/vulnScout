from __future__ import annotations

import pytest

from vulnscout.models import Component, Finding, Vulnerability
from vulnscout.prioritizer import (
    meets_minimum,
    priority_for,
    prioritize,
    score_vulnerability,
    summarize,
)


def make_vulnerability(**overrides) -> Vulnerability:
    defaults = {
        "osv_id": "GHSA-1",
        "summary": "Example",
        "cve_id": "CVE-2020-14343",
        "cvss": 9.8,
        "epss": 0.0624,
        "kev": True,
        "fixed_version": "5.4",
    }
    defaults.update(overrides)
    return Vulnerability(**defaults)


def test_score_uses_all_four_signals() -> None:
    # 9.8*10 + 0.0624*40 + 30 + 5 = 135.496 -> 135.5
    assert score_vulnerability(make_vulnerability()) == pytest.approx(135.5)


def test_score_without_enrichment() -> None:
    bare = make_vulnerability(cvss=None, epss=None, kev=False, fixed_version=None)
    assert score_vulnerability(bare) == 0.0


def test_kev_can_outrank_higher_cvss() -> None:
    exploited = make_vulnerability(cvss=7.5, epss=0.4, kev=True, fixed_version=None)
    theoretical = make_vulnerability(cvss=9.8, epss=0.001, kev=False, fixed_version=None)
    assert score_vulnerability(exploited) > score_vulnerability(theoretical)


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (135.5, "CRITICAL"),
        (110.0, "CRITICAL"),
        (109.9, "HIGH"),
        (80.0, "HIGH"),
        (79.9, "MEDIUM"),
        (50.0, "MEDIUM"),
        (49.9, "LOW"),
        (0.0, "LOW"),
    ],
)
def test_thresholds(score: float, expected: str) -> None:
    assert priority_for(score) == expected


def test_prioritize_sorts_worst_first() -> None:
    component = Component(name="pyyaml", version="5.3", ecosystem="PyPI")
    critical = make_vulnerability()
    low = make_vulnerability(cve_id="CVE-2020-1747", cvss=3.1, epss=0.001, kev=False)
    findings = prioritize([component], {component.key: [low, critical]})
    assert [finding.priority for finding in findings] == ["CRITICAL", "LOW"]
    assert findings[0].vulnerability.cve_id == "CVE-2020-14343"


def test_duplicate_ghsa_and_cve_ids_are_collapsed() -> None:
    component = Component(name="urllib3", version="1.26.4", ecosystem="PyPI")
    via_ghsa = make_vulnerability(osv_id="GHSA-aaaa", cve_id="CVE-2025-66418")
    via_cve = make_vulnerability(osv_id="CVE-2025-66418", cve_id="CVE-2025-66418", cvss=7.5)
    findings = prioritize([component], {component.key: [via_ghsa, via_cve]})
    assert len(findings) == 1
    assert findings[0].vulnerability.display_id == "CVE-2025-66418"


def test_summarize_counts_and_action() -> None:
    component = Component(name="pyyaml", version="5.3", ecosystem="PyPI")
    findings = [
        Finding(component, make_vulnerability(), 135.5, "CRITICAL"),
        Finding(component, make_vulnerability(cve_id="CVE-1", cvss=5.0), 55.0, "MEDIUM"),
    ]
    stats = summarize(findings, component_count=3)
    assert stats["total"] == 2
    assert stats["affected_components"] == 1
    assert stats["components"] == 3
    assert stats["counts"]["CRITICAL"] == 1
    assert stats["counts"]["MEDIUM"] == 1
    assert "pyyaml" in stats["action"]


def test_summarize_without_findings() -> None:
    stats = summarize([], component_count=4)
    assert stats["total"] == 0
    assert "No known vulnerabilities" in stats["action"]


def test_meets_minimum() -> None:
    assert meets_minimum("CRITICAL", "HIGH")
    assert meets_minimum("HIGH", "HIGH")
    assert not meets_minimum("MEDIUM", "HIGH")
    assert meets_minimum("LOW", "NONE")

from __future__ import annotations

from vulnscout.cache import Cache
from vulnscout.models import Component
from vulnscout.pipeline import run_scan


def test_full_scan_ranks_findings(sbom_path, fake_session, cache: Cache) -> None:
    result = run_scan(sbom_path, cache=cache, session=fake_session)

    assert result.target == "sbom"
    assert len(result.components) == 2
    assert len(result.findings) == 3
    assert result.stats["counts"] == {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 1, "LOW": 0}

    worst = result.findings[0]
    assert worst.component.name == "pyyaml"
    assert worst.vulnerability.cve_id == "CVE-2020-14343"
    assert worst.score == 135.5
    assert worst.priority == "CRITICAL"
    assert worst.vulnerability.fixed_version == "5.4"

    priorities = [finding.priority for finding in result.findings]
    assert priorities == ["CRITICAL", "HIGH", "MEDIUM"]


def test_scan_without_nvd_still_scores(sbom_path, fake_session, cache: Cache) -> None:
    result = run_scan(sbom_path, cache=cache, session=fake_session, use_nvd=False)
    assert len(result.findings) == 3
    assert all(finding.vulnerability.cvss is not None for finding in result.findings)


def test_target_override(sbom_path, fake_session, cache: Cache) -> None:
    result = run_scan(sbom_path, target="my-app", cache=cache, session=fake_session)
    assert result.target == "my-app"


def test_component_key_is_stable() -> None:
    component = Component(name="flask", version="2.0.1", ecosystem="PyPI")
    assert component.key == "flask@2.0.1"

from __future__ import annotations

from pathlib import Path

import pytest

from vulnscout.models import Component, Finding, ScanResult, Vulnerability
from vulnscout.prioritizer import summarize
from vulnscout.reporter import ReportError, Reporter, impact_statement


def make_result() -> ScanResult:
    component = Component(name="pyyaml", version="5.3", ecosystem="PyPI", purl="pkg:pypi/pyyaml@5.3")
    vulnerability = Vulnerability(
        osv_id="GHSA-6757-jp84-gxfx",
        summary="Improper Input Validation in PyYAML",
        details="Arbitrary code execution when loading untrusted YAML through full_load.",
        cve_id="CVE-2020-14343",
        cvss=9.8,
        epss=0.0624,
        kev=True,
        fixed_version="5.4",
        references=["https://nvd.nist.gov/vuln/detail/CVE-2020-14343"],
    )
    finding = Finding(component, vulnerability, 135.5, "CRITICAL")
    return ScanResult(
        target="demo-flask-app",
        sbom_path="sbom.cyclonedx.json",
        generated_at="2026-11-28",
        components=[component],
        findings=[finding],
        stats=summarize([finding], 1),
    )


def test_markdown_contains_summary_table_and_details() -> None:
    markdown = Reporter().render_markdown(make_result())

    assert "# Security Advisory – demo-flask-app – 2026-11-28" in markdown
    assert "| CRITICAL | pyyaml 5.3 | CVE-2020-14343 | 9.8 | 6.2% | yes | ≥ 5.4 |" in markdown
    assert "**Impact for you:**" in markdown
    assert "Upgrade pyyaml to 5.4 or later." in markdown
    assert "1 vulnerabilities in 1 of 1 components" in markdown


def test_impact_statement_matches_deserialization() -> None:
    vulnerability = Vulnerability(
        osv_id="X",
        summary="Improper Input Validation",
        details="Code execution via yaml.load and full_load on untrusted input.",
    )
    assert "untrusted serialized data" in impact_statement(vulnerability)


def test_impact_statement_default() -> None:
    vulnerability = Vulnerability(osv_id="X", summary="Something unusual", details="")
    assert "reachable from untrusted input" in impact_statement(vulnerability)


def test_fix_sentence_without_fixed_version() -> None:
    result = make_result()
    result.findings[0].vulnerability.fixed_version = None
    markdown = Reporter().render_markdown(result)
    assert "No fixed release is published for pyyaml yet." in markdown


def test_json_round_trip() -> None:
    result = make_result()
    payload = Reporter().render_json(result)
    restored = ScanResult.from_dict(__import__("json").loads(payload))
    assert restored.target == result.target
    assert restored.findings[0].vulnerability.cve_id == "CVE-2020-14343"
    assert restored.findings[0].priority == "CRITICAL"


def test_writers_create_files(tmp_path: Path) -> None:
    result = make_result()
    reporter = Reporter()
    md = reporter.write_markdown(result, tmp_path / "advisory.md")
    js = reporter.write_json(result, tmp_path / "result.json")
    assert md.exists() and md.read_text(encoding="utf-8").startswith("# Security Advisory")
    assert js.exists() and '"CVE-2020-14343"' in js.read_text(encoding="utf-8")


def test_pdf_when_backend_available(tmp_path: Path) -> None:
    destination = tmp_path / "advisory.pdf"
    try:
        Reporter().write_pdf(make_result(), destination)
    except ReportError as exc:  # pragma: no cover - depends on optional deps
        pytest.skip(str(exc))
    assert destination.read_bytes().startswith(b"%PDF")

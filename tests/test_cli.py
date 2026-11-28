from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from vulnscout.cli import app
from vulnscout.models import Component, Finding, ScanResult, Vulnerability
from vulnscout.prioritizer import summarize

runner = CliRunner()


def make_result() -> ScanResult:
    component = Component(name="pyyaml", version="5.3", ecosystem="PyPI")
    vulnerability = Vulnerability(
        osv_id="GHSA-6757-jp84-gxfx",
        summary="Improper Input Validation in PyYAML",
        cve_id="CVE-2020-14343",
        cvss=9.8,
        epss=0.0624,
        kev=True,
        fixed_version="5.4",
    )
    finding = Finding(component, vulnerability, 135.5, "CRITICAL")
    return ScanResult(
        target="fixture-app",
        sbom_path="sbom.json",
        generated_at="2026-11-28",
        components=[component],
        findings=[finding],
        stats=summarize([finding], 1),
    )


@pytest.fixture
def patched_run(monkeypatch: pytest.MonkeyPatch):
    result = make_result()

    def fake_run_scan(*args, **kwargs) -> ScanResult:
        return result

    monkeypatch.setattr("vulnscout.cli.run_scan", fake_run_scan)
    return result


def test_scan_writes_reports(sbom_path: Path, tmp_path: Path, patched_run) -> None:
    out = tmp_path / "reports"
    response = runner.invoke(
        app, ["scan", str(sbom_path), "--out", str(out), "--no-cache", "--quiet"]
    )

    assert response.exit_code == 0, response.output
    assert "CVE-2020-14343" in response.output
    assert (out / "advisory_2026-11-28.md").exists()
    assert (out / "vulnscout_2026-11-28.json").exists()


def test_fail_on_gate_exits_one(sbom_path: Path, tmp_path: Path, patched_run) -> None:
    response = runner.invoke(
        app,
        ["scan", str(sbom_path), "--out", str(tmp_path), "--no-cache", "--quiet",
         "--fail-on", "CRITICAL"],
    )
    assert response.exit_code == 1


def test_fail_on_none_never_fails(sbom_path: Path, tmp_path: Path, patched_run) -> None:
    response = runner.invoke(
        app,
        ["scan", str(sbom_path), "--out", str(tmp_path), "--no-cache", "--quiet",
         "--fail-on", "none"],
    )
    assert response.exit_code == 0


def test_invalid_priority_is_rejected(sbom_path: Path, patched_run) -> None:
    response = runner.invoke(app, ["scan", str(sbom_path), "--min-priority", "urgent"])
    assert response.exit_code == 2


def test_min_priority_filters_findings(sbom_path: Path, tmp_path: Path, patched_run) -> None:
    response = runner.invoke(
        app,
        ["scan", str(sbom_path), "--out", str(tmp_path), "--no-cache", "--quiet",
         "--min-priority", "CRITICAL", "--no-json"],
    )
    assert response.exit_code == 0
    assert "pyyaml 5.3" in response.output


def test_report_rerenders_from_json(sbom_path: Path, tmp_path: Path, patched_run) -> None:
    out = tmp_path / "reports"
    runner.invoke(app, ["scan", str(sbom_path), "--out", str(out), "--no-cache", "--quiet"])
    saved = out / "vulnscout_2026-11-28.json"

    rerender = tmp_path / "rerender"
    response = runner.invoke(app, ["report", str(saved), "--out", str(rerender)])
    assert response.exit_code == 0, response.output
    assert (rerender / "advisory_2026-11-28.md").exists()


def test_version_command() -> None:
    response = runner.invoke(app, ["version"])
    assert response.exit_code == 0
    assert "vulnscout 0.1.0" in response.output

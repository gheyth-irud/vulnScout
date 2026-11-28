"""Command line interface (typer)."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer

from . import __version__
from .cache import Cache
from .models import PRIORITY_ORDER, ScanResult
from .pipeline import run_scan
from .prioritizer import meets_minimum, summarize
from .reporter import ReportError, Reporter

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="VulnScout – vulnerability intelligence for SBOMs.",
)

PRIORITY_NAMES = {*PRIORITY_ORDER, "NONE"}


def _validate_priority(value: str, option: str) -> str:
    upper = value.strip().upper()
    if upper not in PRIORITY_NAMES:
        raise typer.BadParameter(
            f"{option} must be one of: {', '.join(sorted(PRIORITY_NAMES))}"
        )
    return upper


def _progress(quiet: bool):
    if quiet:
        return None

    def report(message: str) -> None:
        typer.echo(f"  · {message}", err=True)

    return report


def _print_findings(result: ScanResult) -> None:
    counts = result.stats.get("counts", {})
    typer.echo(
        f"{result.stats.get('total', 0)} findings in "
        f"{result.stats.get('affected_components', 0)}/{result.stats.get('components', 0)} "
        f"components "
        f"({counts.get('CRITICAL', 0)} critical, {counts.get('HIGH', 0)} high, "
        f"{counts.get('MEDIUM', 0)} medium, {counts.get('LOW', 0)} low)"
    )
    if not result.findings:
        typer.echo("Nothing to remediate.")
        return

    typer.echo("")
    typer.echo(f"{'PRIORITY':<9} {'SCORE':>6}  {'COMPONENT':<24} {'VULN':<18} {'CVSS':>5}  FIX")
    for finding in result.findings:
        vuln = finding.vulnerability
        cvss = f"{vuln.cvss:.1f}" if vuln.cvss is not None else "n/a"
        fix = f"\u2265 {vuln.fixed_version}" if vuln.fixed_version else "-"
        component = f"{finding.component.name} {finding.component.version}"
        typer.echo(
            f"{finding.priority:<9} {finding.score:>6.1f}  {component:<24.24} "
            f"{vuln.display_id:<18.18} {cvss:>5}  {fix}"
        )


@app.command()
def scan(
    sbom: Path = typer.Argument(
        ..., exists=True, dir_okay=False, readable=True, help="CycloneDX JSON SBOM (e.g. from syft)."
    ),
    out: Path = typer.Option(Path("reports"), "--out", "-o", help="Directory for reports."),
    target: Optional[str] = typer.Option(
        None, "--target", help="Name used in the advisory title (default: SBOM file name)."
    ),
    write_md: bool = typer.Option(True, "--md/--no-md", help="Write a Markdown advisory."),
    write_pdf_flag: bool = typer.Option(False, "--pdf", help="Also write a PDF advisory."),
    write_json_flag: bool = typer.Option(
        True, "--json/--no-json", help="Write machine-readable results."
    ),
    min_priority: str = typer.Option(
        "LOW", "--min-priority", help="Hide findings below this priority."
    ),
    fail_on: str = typer.Option(
        "none", "--fail-on", help="Exit with code 1 when a finding reaches this priority (CI gate)."
    ),
    use_nvd: bool = typer.Option(True, "--nvd/--no-nvd", help="Use NVD for authoritative CVSS."),
    nvd_api_key: Optional[str] = typer.Option(
        None, "--nvd-api-key", envvar="NVD_API_KEY", help="NVD API key (raises the rate limit)."
    ),
    nvd_delay: Optional[float] = typer.Option(
        None, "--nvd-delay", help="Seconds between NVD requests."
    ),
    refresh: bool = typer.Option(False, "--refresh", help="Ignore cached API responses."),
    no_cache: bool = typer.Option(False, "--no-cache", help="Do not read or write the cache."),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Suppress progress output."),
) -> None:
    """Scan an SBOM and write an advisory."""
    minimum = _validate_priority(min_priority, "--min-priority")
    gate = _validate_priority(fail_on, "--fail-on")

    cache = Cache(enabled=not no_cache)
    if refresh:
        cache.clear()

    typer.echo(f"VulnScout {__version__} – {sbom}")
    result = run_scan(
        sbom,
        target=target,
        cache=cache,
        nvd_api_key=nvd_api_key,
        nvd_delay=nvd_delay,
        use_nvd=use_nvd,
        progress=_progress(quiet),
    )

    if minimum != "LOW":
        result.findings = [
            finding for finding in result.findings if meets_minimum(finding.priority, minimum)
        ]
    result.stats = summarize(result.findings, len(result.components))

    _print_findings(result)

    reporter = Reporter()
    stem = f"advisory_{result.generated_at}"
    written: list[Path] = []

    if write_md:
        written.append(reporter.write_markdown(result, out / f"{stem}.md"))
    if write_json_flag:
        written.append(reporter.write_json(result, out / f"vulnscout_{result.generated_at}.json"))
    if write_pdf_flag:
        try:
            written.append(reporter.write_pdf(result, out / f"{stem}.pdf"))
        except ReportError as exc:
            typer.echo(f"! PDF not written: {exc}", err=True)

    if written:
        typer.echo("")
        for path in written:
            typer.echo(f"Wrote {path}")

    cache.close()

    if gate != "NONE" and any(
        meets_minimum(finding.priority, gate) for finding in result.findings
    ):
        typer.echo(f"Failing build: findings at or above {gate}.", err=True)
        raise typer.Exit(code=1)


@app.command()
def report(
    results: Path = typer.Argument(
        ..., exists=True, dir_okay=False, readable=True, help="JSON file written by 'vulnscout scan'."
    ),
    out: Path = typer.Option(Path("reports"), "--out", "-o", help="Directory for reports."),
    write_md: bool = typer.Option(True, "--md/--no-md", help="Write a Markdown advisory."),
    write_pdf_flag: bool = typer.Option(False, "--pdf", help="Also write a PDF advisory."),
) -> None:
    """Re-render an advisory from previously saved JSON results."""
    import json

    data = json.loads(results.read_text(encoding="utf-8"))
    result = ScanResult.from_dict(data)

    reporter = Reporter()
    stem = f"advisory_{result.generated_at}"
    if write_md:
        typer.echo(f"Wrote {reporter.write_markdown(result, out / f'{stem}.md')}")
    if write_pdf_flag:
        try:
            typer.echo(f"Wrote {reporter.write_pdf(result, out / f'{stem}.pdf')}")
        except ReportError as exc:
            typer.echo(f"! PDF not written: {exc}", err=True)


@app.command()
def version() -> None:
    """Print the VulnScout version."""
    typer.echo(f"vulnscout {__version__}")


if __name__ == "__main__":  # pragma: no cover
    app()

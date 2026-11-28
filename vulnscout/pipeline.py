"""Scan orchestration: SBOM -> OSV -> enrichment -> ranking."""

from __future__ import annotations

import logging
from datetime import date
from pathlib import Path
from typing import Any, Callable

from .cache import Cache
from .enrich import Enricher
from .models import ScanResult
from .osv_client import scan_components
from .prioritizer import prioritize, summarize
from .sbom_parser import parse_sbom

log = logging.getLogger(__name__)

Progress = Callable[[str], None] | None


def run_scan(
    sbom_path: str | Path,
    *,
    target: str | None = None,
    cache: Cache | None = None,
    session: Any = None,
    nvd_api_key: str | None = None,
    nvd_delay: float | None = None,
    use_nvd: bool = True,
    progress: Progress = None,
) -> ScanResult:
    """Run the full pipeline and return a :class:`ScanResult`."""
    cache = cache or Cache(enabled=False)

    components = parse_sbom(sbom_path)
    if progress:
        progress(f"Parsed {len(components)} component(s) from {Path(sbom_path).name}")

    vulnerabilities = scan_components(
        components, cache=cache, session=session, progress=progress
    )
    matches = [vuln for vulns in vulnerabilities.values() for vuln in vulns]
    if progress:
        progress(f"OSV reported {len(matches)} matching vulnerabilit{'y' if len(matches) == 1 else 'ies'}")

    if matches:
        Enricher(
            session=session,
            cache=cache,
            nvd_api_key=nvd_api_key,
            nvd_delay=nvd_delay,
            use_nvd=use_nvd,
            progress=progress,
        ).enrich(matches)

    findings = prioritize(components, vulnerabilities)
    stats = summarize(findings, len(components))

    return ScanResult(
        target=target or Path(sbom_path).stem,
        sbom_path=str(sbom_path),
        generated_at=date.today().isoformat(),
        components=components,
        findings=findings,
        stats=stats,
    )

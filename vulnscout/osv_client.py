"""OSV.dev client: batch queries plus per-vulnerability details."""

from __future__ import annotations

import logging
from collections.abc import Iterable, Iterator, Sequence
from typing import Any, Callable

import requests

from .cache import Cache, DAY
from .cvss import base_score, severity_for, normalize_severity
from .models import Component, Vulnerability

log = logging.getLogger(__name__)

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"
BATCH_LIMIT = 500
DETAIL_TTL = DAY

Progress = Callable[[str], None] | None


class OsvError(RuntimeError):
    """Raised when OSV cannot be queried."""


def scan_components(
    components: Sequence[Component],
    cache: Cache | None = None,
    session: requests.Session | None = None,
    timeout: float = 30.0,
    progress: Progress = None,
) -> dict[str, list[Vulnerability]]:
    """Map ``component.key`` to the vulnerabilities OSV reports for it."""
    results: dict[str, list[Vulnerability]] = {component.key: [] for component in components}
    if not components:
        return results

    cache = cache or Cache(enabled=False)
    session = session or requests.Session()

    ids_by_component: dict[str, list[str]] = {}
    for chunk in _chunks(components, BATCH_LIMIT):
        queries = [
            {
                "package": {"name": component.name, "ecosystem": component.ecosystem},
                "version": component.version,
            }
            for component in chunk
        ]
        if progress:
            progress(f"OSV: querying {len(queries)} component(s)")
        response = session.post(OSV_BATCH_URL, json={"queries": queries}, timeout=timeout)
        if response.status_code >= 400:
            raise OsvError(f"OSV querybatch returned HTTP {response.status_code}")
        payload = response.json()
        for component, entry in zip(chunk, payload.get("results") or []):
            ids_by_component[component.key] = [
                vuln["id"] for vuln in entry.get("vulns") or [] if vuln.get("id")
            ]

    unique_ids = sorted({vuln_id for ids in ids_by_component.values() for vuln_id in ids})
    details: dict[str, dict[str, Any]] = {}
    for vuln_id in unique_ids:
        detail = _fetch_detail(vuln_id, cache, session, timeout)
        if detail:
            details[vuln_id] = detail

    for component in components:
        for vuln_id in ids_by_component.get(component.key, []):
            detail = details.get(vuln_id)
            if detail:
                results[component.key].append(build_vulnerability(detail, component))

    return results


def build_vulnerability(detail: dict[str, Any], component: Component) -> Vulnerability:
    """Convert an OSV record into our model for one component."""
    osv_id = str(detail.get("id") or "UNKNOWN")
    aliases = [str(alias) for alias in detail.get("aliases") or []]
    cve_id = _pick_cve(osv_id, aliases)

    vector = _cvss_vector(detail)
    score = base_score(vector) if vector else None
    severity = normalize_severity((detail.get("database_specific") or {}).get("severity"))
    if severity is None:
        severity = severity_for(score)

    summary = (detail.get("summary") or "").strip()
    if not summary:
        summary = _first_sentence(detail.get("details") or "") or osv_id

    return Vulnerability(
        osv_id=osv_id,
        summary=summary,
        details=(detail.get("details") or "").strip(),
        cve_id=cve_id,
        aliases=aliases,
        cvss=score,
        cvss_vector=vector,
        severity=severity,
        fixed_version=fixed_version_for(detail, component),
        references=[ref["url"] for ref in detail.get("references") or [] if ref.get("url")][:5],
    )


def fixed_version_for(detail: dict[str, Any], component: Component) -> str | None:
    """Lowest 'fixed' event that is newer than the installed version."""
    candidates: list[str] = []
    for affected in detail.get("affected") or []:
        package = affected.get("package") or {}
        if package.get("ecosystem") and package["ecosystem"] != component.ecosystem:
            continue
        if package.get("name") and package["name"].lower() != component.name.lower():
            continue
        for version_range in affected.get("ranges") or []:
            for event in version_range.get("events") or []:
                fixed = event.get("fixed")
                if fixed and is_newer(fixed, component.version):
                    candidates.append(str(fixed))
    if not candidates:
        return None
    return min(candidates, key=version_key)


def is_newer(candidate: str, installed: str) -> bool:
    try:
        return version_key(candidate) > version_key(installed)
    except TypeError:  # pragma: no cover - defensive
        return candidate != installed


def version_key(version: str) -> tuple[int, Any]:
    """Sort key that prefers PEP 440 but tolerates non-Python versions."""
    from packaging.version import InvalidVersion, Version

    try:
        return (0, Version(str(version)))
    except InvalidVersion:
        return (1, str(version))


def _fetch_detail(
    vuln_id: str,
    cache: Cache,
    session: requests.Session,
    timeout: float,
) -> dict[str, Any] | None:
    cached = cache.get("osv", vuln_id, DETAIL_TTL)
    if isinstance(cached, dict):
        return cached

    response = session.get(OSV_VULN_URL.format(vuln_id=vuln_id), timeout=timeout)
    if response.status_code >= 400:
        log.warning("OSV detail lookup failed for %s (HTTP %s)", vuln_id, response.status_code)
        return None
    payload = response.json()
    if isinstance(payload, dict):
        cache.put("osv", vuln_id, payload)
        return payload
    return None


def _pick_cve(osv_id: str, aliases: Iterable[str]) -> str | None:
    for alias in aliases:
        if alias.upper().startswith("CVE-"):
            return alias.upper()
    if osv_id.upper().startswith("CVE-"):
        return osv_id.upper()
    return None


def _cvss_vector(detail: dict[str, Any]) -> str | None:
    fallback = None
    for entry in detail.get("severity") or []:
        vector = (entry or {}).get("score")
        if not isinstance(vector, str):
            continue
        if "CVSS:3" in vector:
            return vector
        fallback = fallback or vector
    return fallback


def _first_sentence(text: str) -> str:
    text = " ".join(text.split())
    if not text:
        return ""
    end = text.find(". ")
    return text[: end + 1] if end > 0 else text[:200]


def _chunks(items: Sequence[Any], size: int) -> Iterator[Sequence[Any]]:
    for start in range(0, len(items), size):
        yield items[start : start + size]

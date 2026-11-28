"""Enrichment from NVD (CVSS), FIRST EPSS (exploit probability) and CISA KEV."""

from __future__ import annotations

import logging
import time
from collections.abc import Sequence
from typing import Any, Callable

import requests

from .cache import Cache, DAY
from .cvss import normalize_severity, severity_for
from .models import Vulnerability

log = logging.getLogger(__name__)

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"
KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)

NVD_TTL = 7 * DAY
EPSS_TTL = 12 * 60 * 60
KEV_TTL = DAY

# NVD allows 5 requests / 30 s anonymously and 50 / 30 s with an API key.
NVD_DELAY_ANONYMOUS = 6.2
NVD_DELAY_WITH_KEY = 0.7

Progress = Callable[[str], None] | None


class EnrichError(RuntimeError):
    """Raised when an enrichment source cannot be queried."""


class Enricher:
    """Adds CVSS, EPSS and KEV data to OSV findings."""

    def __init__(
        self,
        session: requests.Session | None = None,
        cache: Cache | None = None,
        nvd_api_key: str | None = None,
        nvd_delay: float | None = None,
        timeout: float = 30.0,
        use_nvd: bool = True,
        progress: Progress = None,
    ) -> None:
        self.session = session or requests.Session()
        self.cache = cache or Cache(enabled=False)
        self.nvd_api_key = nvd_api_key
        self.nvd_delay = (
            nvd_delay
            if nvd_delay is not None
            else (NVD_DELAY_WITH_KEY if nvd_api_key else NVD_DELAY_ANONYMOUS)
        )
        self.timeout = timeout
        self.use_nvd = use_nvd
        self.progress = progress
        self._last_nvd_call = 0.0
        self._kev: dict[str, dict[str, Any]] | None = None

    # ------------------------------------------------------------------ KEV
    def kev_catalog(self) -> dict[str, dict[str, Any]]:
        if self._kev is not None:
            return self._kev

        payload = self.cache.get("kev", "feed", KEV_TTL)
        if payload is None:
            if self.progress:
                self.progress("KEV: downloading CISA catalogue")
            response = self.session.get(KEV_URL, timeout=self.timeout)
            if response.status_code >= 400:
                raise EnrichError(f"CISA KEV returned HTTP {response.status_code}")
            payload = response.json()
            self.cache.put("kev", "feed", payload)

        catalog: dict[str, dict[str, Any]] = {}
        for item in payload.get("vulnerabilities") or []:
            cve = str(item.get("cveID") or "").upper()
            if not cve:
                continue
            catalog[cve] = {
                "date_added": item.get("dateAdded"),
                "name": item.get("vulnerabilityName"),
                "ransomware": item.get("knownRansomwareCampaignUse"),
            }
        self._kev = catalog
        return catalog

    # ----------------------------------------------------------------- EPSS
    def epss_scores(self, cves: Sequence[str]) -> dict[str, dict[str, float | None]]:
        scores: dict[str, dict[str, float | None]] = {}
        missing: list[str] = []

        for cve in cves:
            cached = self.cache.get("epss", cve, EPSS_TTL)
            if isinstance(cached, dict):
                scores[cve] = cached
            else:
                missing.append(cve)

        for start in range(0, len(missing), 100):
            chunk = missing[start : start + 100]
            if self.progress:
                self.progress(f"EPSS: querying {len(chunk)} CVE(s)")
            response = self.session.get(
                EPSS_URL, params={"cve": ",".join(chunk)}, timeout=self.timeout
            )
            if response.status_code >= 400:
                raise EnrichError(f"FIRST EPSS returned HTTP {response.status_code}")
            for row in response.json().get("data") or []:
                cve = str(row.get("cve") or "").upper()
                if not cve:
                    continue
                value = {
                    "epss": _to_float(row.get("epss")),
                    "percentile": _to_float(row.get("percentile")),
                }
                scores[cve] = value
                self.cache.put("epss", cve, value)

        return scores

    # ------------------------------------------------------------------ NVD
    def nvd_metrics(self, cve: str) -> dict[str, Any] | None:
        cached = self.cache.get("nvd", cve, NVD_TTL)
        if isinstance(cached, dict):
            return cached

        self._throttle()
        headers = {"apiKey": self.nvd_api_key} if self.nvd_api_key else {}
        if self.progress:
            self.progress(f"NVD: fetching {cve}")
        response = self.session.get(
            NVD_URL, params={"cveId": cve}, timeout=self.timeout, headers=headers
        )
        self._last_nvd_call = time.monotonic()

        if response.status_code == 404:
            metrics = None
        elif response.status_code >= 400:
            raise EnrichError(f"NVD returned HTTP {response.status_code} for {cve}")
        else:
            metrics = parse_nvd(response.json(), cve)

        if metrics is not None:
            self.cache.put("nvd", cve, metrics)
        return metrics

    def _throttle(self) -> None:
        if self.nvd_delay <= 0:
            return
        elapsed = time.monotonic() - self._last_nvd_call
        remaining = self.nvd_delay - elapsed
        if remaining > 0:
            time.sleep(remaining)

    # -------------------------------------------------------------- combine
    def enrich(self, vulnerabilities: Sequence[Vulnerability]) -> list[Vulnerability]:
        """Fill in CVSS/EPSS/KEV; failures degrade gracefully and are logged."""
        cves = sorted({v.cve_id for v in vulnerabilities if v.cve_id})
        if not cves:
            return list(vulnerabilities)

        kev: dict[str, dict[str, Any]] = {}
        try:
            kev = self.kev_catalog()
        except (EnrichError, requests.RequestException, ValueError) as exc:
            log.warning("KEV enrichment unavailable: %s", exc)

        epss: dict[str, dict[str, float | None]] = {}
        try:
            epss = self.epss_scores(cves)
        except (EnrichError, requests.RequestException, ValueError) as exc:
            log.warning("EPSS enrichment unavailable: %s", exc)

        nvd: dict[str, dict[str, Any] | None] = {}
        if self.use_nvd:
            for cve in cves:
                try:
                    nvd[cve] = self.nvd_metrics(cve)
                except (EnrichError, requests.RequestException, ValueError) as exc:
                    log.warning("NVD enrichment failed for %s: %s", cve, exc)
                    nvd[cve] = None

        for vulnerability in vulnerabilities:
            cve = vulnerability.cve_id
            if not cve:
                continue

            kev_entry = kev.get(cve)
            if kev_entry:
                vulnerability.kev = True
                vulnerability.kev_date_added = kev_entry.get("date_added")

            scores = epss.get(cve) or {}
            vulnerability.epss = scores.get("epss")
            vulnerability.epss_percentile = scores.get("percentile")

            metrics = nvd.get(cve) or {}
            if metrics.get("cvss") is not None:
                vulnerability.cvss = metrics["cvss"]
                vulnerability.cvss_vector = metrics.get("vector") or vulnerability.cvss_vector
                vulnerability.severity = (
                    normalize_severity(metrics.get("severity")) or vulnerability.severity
                )
            if vulnerability.cvss is not None and not vulnerability.severity:
                vulnerability.severity = severity_for(vulnerability.cvss)

        return list(vulnerabilities)


def parse_nvd(payload: dict[str, Any], cve: str) -> dict[str, Any] | None:
    """Extract base score, vector and severity from an NVD 2.0 response."""
    for entry in payload.get("vulnerabilities") or []:
        cve_entry = entry.get("cve") or {}
        if str(cve_entry.get("id") or "").upper() != cve.upper():
            continue
        metrics = cve_entry.get("metrics") or {}
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            values = metrics.get(key) or []
            if not values:
                continue
            data = values[0].get("cvssData") or {}
            score = data.get("baseScore")
            if score is None:
                continue
            return {
                "cvss": float(score),
                "vector": data.get("vectorString"),
                "severity": data.get("baseSeverity") or values[0].get("baseSeverity"),
                "source": values[0].get("source"),
                "version": key,
            }
    return None


def _to_float(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None

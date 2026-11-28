from __future__ import annotations

import requests

from vulnscout.cache import Cache
from vulnscout.enrich import Enricher, parse_nvd
from vulnscout.models import Vulnerability


def make_vulnerability(cve: str = "CVE-2020-14343") -> Vulnerability:
    return Vulnerability(osv_id="GHSA-1", summary="Example", cve_id=cve)


def test_parse_nvd_prefers_cvss_v31() -> None:
    payload = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2020-14343",
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "cvssData": {
                                    "baseScore": 9.8,
                                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                    "baseSeverity": "CRITICAL",
                                }
                            }
                        ]
                    },
                }
            }
        ]
    }
    metrics = parse_nvd(payload, "CVE-2020-14343")
    assert metrics is not None
    assert metrics["cvss"] == 9.8
    assert metrics["severity"] == "CRITICAL"


def test_parse_nvd_missing_cve_returns_none() -> None:
    assert parse_nvd({"vulnerabilities": []}, "CVE-0000-0000") is None


def test_enrich_fills_cvss_epss_and_kev(fake_session, cache: Cache) -> None:
    vulnerability = make_vulnerability()
    enricher = Enricher(session=fake_session, cache=cache, nvd_delay=0)
    enricher.enrich([vulnerability])

    assert vulnerability.cvss == 9.8
    assert vulnerability.epss == 0.06241
    assert vulnerability.kev is True
    assert vulnerability.kev_date_added == "2024-03-25"
    assert vulnerability.severity == "CRITICAL"


def test_nvd_overrides_osv_vector(fake_session, cache: Cache) -> None:
    vulnerability = Vulnerability(
        osv_id="GHSA-h5c8-rqwp-cp95",
        summary="Jinja",
        cve_id="CVE-2024-22195",
        cvss=6.1,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    )
    Enricher(session=fake_session, cache=cache, nvd_delay=0).enrich([vulnerability])
    assert vulnerability.cvss == 5.4
    assert vulnerability.severity == "MEDIUM"


class BrokenSession:
    def get(self, *args, **kwargs):
        raise requests.RequestException("network down")


def test_missing_network_degrades_gracefully(cache: Cache) -> None:
    vulnerability = make_vulnerability()
    enricher = Enricher(session=BrokenSession(), cache=cache, nvd_delay=0)
    result = enricher.enrich([vulnerability])
    assert result == [vulnerability]
    assert vulnerability.cvss is None
    assert vulnerability.kev is False


def test_vulnerability_without_cve_is_untouched(fake_session, cache: Cache) -> None:
    vulnerability = Vulnerability(osv_id="GHSA-only", summary="No CVE")
    Enricher(session=fake_session, cache=cache, nvd_delay=0).enrich([vulnerability])
    assert vulnerability.cvss is None
    assert vulnerability.epss is None

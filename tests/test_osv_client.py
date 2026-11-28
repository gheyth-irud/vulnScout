from __future__ import annotations

from pathlib import Path

from vulnscout.cache import Cache
from vulnscout.models import Component
from vulnscout.osv_client import (
    build_vulnerability,
    fixed_version_for,
    is_newer,
    scan_components,
    version_key,
)

PYYAML = Component(name="pyyaml", version="5.3", ecosystem="PyPI", purl="pkg:pypi/pyyaml@5.3")
JINJA2 = Component(name="Jinja2", version="2.11.2", ecosystem="PyPI")


def test_batch_scan_maps_components_to_vulnerabilities(fake_session) -> None:
    results = scan_components([PYYAML, JINJA2], cache=Cache(enabled=False), session=fake_session)

    pyyaml = results[PYYAML.key]
    assert len(pyyaml) == 2
    assert {vuln.cve_id for vuln in pyyaml} == {"CVE-2020-14343", "CVE-2020-1747"}

    first = next(vuln for vuln in pyyaml if vuln.cve_id == "CVE-2020-14343")
    assert first.cvss == 9.8
    assert first.fixed_version == "5.4"
    assert first.severity == "HIGH" or first.severity == "CRITICAL"

    jinja = results[JINJA2.key]
    assert len(jinja) == 1
    assert jinja[0].fixed_version == "3.1.3"


def test_batch_posts_all_components_at_once(fake_session) -> None:
    scan_components([PYYAML, JINJA2], cache=Cache(enabled=False), session=fake_session)
    assert len(fake_session.post_calls) == 1
    queries = fake_session.post_calls[0]["json"]["queries"]
    assert queries[0] == {"package": {"name": "pyyaml", "ecosystem": "PyPI"}, "version": "5.3"}


def test_details_are_cached(fake_session, tmp_path: Path) -> None:
    cache = Cache(path=tmp_path / "cache.db")
    scan_components([PYYAML], cache=cache, session=fake_session)
    detail_calls = [c for c in fake_session.get_calls if "/v1/vulns/" in c["url"]]
    assert len(detail_calls) == 2

    calls_before = len(fake_session.get_calls)
    scan_components([PYYAML], cache=cache, session=fake_session)
    assert len(fake_session.get_calls) == calls_before  # everything from cache


def test_fixed_version_picks_lowest_newer_release() -> None:
    detail = {
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "pyyaml"},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": "5.4"}, {"fixed": "5.3.1"}],
                    }
                ],
            }
        ]
    }
    assert fixed_version_for(detail, PYYAML) == "5.3.1"


def test_fixed_version_ignores_older_releases() -> None:
    detail = {
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "pyyaml"},
                "ranges": [{"events": [{"fixed": "5.2"}]}],
            }
        ]
    }
    assert fixed_version_for(detail, PYYAML) is None


def test_build_vulnerability_falls_back_to_osv_id() -> None:
    detail = {
        "id": "GHSA-aaaa-bbbb-cccc",
        "summary": "No CVE alias here",
        "details": "Something bad.",
        "aliases": [],
    }
    vulnerability = build_vulnerability(detail, PYYAML)
    assert vulnerability.cve_id is None
    assert vulnerability.display_id == "GHSA-aaaa-bbbb-cccc"


def test_version_helpers() -> None:
    assert is_newer("5.4", "5.3")
    assert not is_newer("5.2", "5.3")
    assert version_key("5.4") > version_key("5.3.1")

"""Shared fixtures: canned API responses so tests never touch the network."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from vulnscout.cache import Cache
from vulnscout.enrich import EPSS_URL, KEV_URL, NVD_URL
from vulnscout.osv_client import OSV_BATCH_URL

FIXTURES = Path(__file__).parent / "fixtures"


def load(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


class FakeResponse:
    def __init__(self, payload: Any, status_code: int = 200) -> None:
        self.payload = payload
        self.status_code = status_code

    def json(self) -> Any:
        return self.payload


class FakeSession:
    """Minimal requests.Session stand-in wired to the fixture files."""

    def __init__(self) -> None:
        self.post_calls: list[dict[str, Any]] = []
        self.get_calls: list[dict[str, Any]] = []
        self.batch = load("osv_batch.json")
        self.details = {}
        for name in ("osv_pyyaml_1.json", "osv_pyyaml_2.json", "osv_jinja2.json"):
            record = load(name)
            self.details[record["id"]] = record
        self.nvd = load("nvd.json")
        self.epss = load("epss.json")
        self.kev = load("kev.json")

    def post(self, url: str, json: Any = None, timeout: Any = None, **kwargs: Any) -> FakeResponse:
        self.post_calls.append({"url": url, "json": json})
        assert url == OSV_BATCH_URL, url
        return FakeResponse(self.batch)

    def get(
        self,
        url: str,
        params: dict[str, Any] | None = None,
        timeout: Any = None,
        headers: dict[str, str] | None = None,
        **kwargs: Any,
    ) -> FakeResponse:
        self.get_calls.append({"url": url, "params": params})
        if url == KEV_URL:
            return FakeResponse(self.kev)
        if url == EPSS_URL:
            return FakeResponse(self.epss)
        if url == NVD_URL:
            cve = (params or {}).get("cveId")
            payload = self.nvd.get(cve)
            if payload is None:
                return FakeResponse({}, status_code=404)
            return FakeResponse(payload)
        if url.startswith("https://api.osv.dev/v1/vulns/"):
            vuln_id = url.rsplit("/", 1)[-1]
            return FakeResponse(self.details[vuln_id])
        raise AssertionError(f"unexpected URL: {url}")


@pytest.fixture
def fake_session() -> FakeSession:
    return FakeSession()


@pytest.fixture
def sbom_path() -> Path:
    return FIXTURES / "sbom.json"


@pytest.fixture
def cache(tmp_path: Path) -> Cache:
    return Cache(path=tmp_path / "cache.db")

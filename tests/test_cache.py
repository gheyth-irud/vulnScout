from __future__ import annotations

from pathlib import Path

from vulnscout.cache import Cache


def test_round_trip(tmp_path: Path) -> None:
    cache = Cache(path=tmp_path / "c.db")
    cache.put("osv", "CVE-1", {"id": "CVE-1"})
    assert cache.get("osv", "CVE-1") == {"id": "CVE-1"}
    cache.close()


def test_ttl_expiry(tmp_path: Path) -> None:
    cache = Cache(path=tmp_path / "c.db")
    cache.put("osv", "CVE-1", {"id": "CVE-1"})
    assert cache.get("osv", "CVE-1", ttl=-1) is None
    cache.close()


def test_namespaces_are_separate(tmp_path: Path) -> None:
    cache = Cache(path=tmp_path / "c.db")
    cache.put("osv", "X", 1)
    cache.put("nvd", "X", 2)
    assert cache.get("osv", "X") == 1
    assert cache.get("nvd", "X") == 2
    cache.close()


def test_disabled_cache_never_stores(tmp_path: Path) -> None:
    cache = Cache(path=tmp_path / "c.db", enabled=False)
    cache.put("osv", "X", 1)
    assert cache.get("osv", "X") is None
    cache.close()


def test_clear(tmp_path: Path) -> None:
    cache = Cache(path=tmp_path / "c.db")
    cache.put("osv", "X", 1)
    cache.clear()
    assert cache.get("osv", "X") is None
    cache.close()

from __future__ import annotations

import pytest

from vulnscout.cvss import base_score, normalize_severity, parse_vector, severity_for


def test_network_low_complexity_scores_98() -> None:
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert base_score(vector) == 9.8


def test_high_complexity_scores_81() -> None:
    vector = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert base_score(vector) == 8.1


def test_scope_changed_still_scores() -> None:
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
    assert base_score(vector) == 6.1


def test_zero_impact_scores_zero() -> None:
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"
    assert base_score(vector) == 0.0


@pytest.mark.parametrize(
    "vector",
    ["", "not-a-vector", "CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"],
)
def test_invalid_vectors_return_none(vector: str) -> None:
    assert base_score(vector) is None


def test_parse_vector() -> None:
    parsed = parse_vector("CVSS:3.1/AV:N/AC:L")
    assert parsed == {"AV": "N", "AC": "L"}


def test_severity_bands() -> None:
    assert severity_for(9.8) == "CRITICAL"
    assert severity_for(7.0) == "HIGH"
    assert severity_for(4.0) == "MEDIUM"
    assert severity_for(0.1) == "LOW"
    assert severity_for(None) is None


def test_normalize_severity() -> None:
    assert normalize_severity("MODERATE") == "MEDIUM"
    assert normalize_severity("high") == "HIGH"
    assert normalize_severity("whatever") is None

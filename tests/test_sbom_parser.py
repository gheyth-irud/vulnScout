from __future__ import annotations

from pathlib import Path

import pytest

from vulnscout.sbom_parser import SbomError, parse_cyclonedx, parse_purl, parse_sbom

DEMO_SBOM = Path(__file__).parents[1] / "examples" / "demo-flask-app" / "sbom.cyclonedx.json"


def test_parse_demo_sbom() -> None:
    components = parse_sbom(DEMO_SBOM)
    names = {component.name: component.version for component in components}
    assert names == {
        "flask": "2.0.1",
        "jinja2": "2.11.2",
        "requests": "2.25.0",
        "pyyaml": "5.3",
        "urllib3": "1.26.4",
    }
    assert all(component.ecosystem == "PyPI" for component in components)


@pytest.mark.parametrize(
    ("purl", "expected"),
    [
        ("pkg:pypi/pyyaml@5.3", ("pyyaml", "5.3", "PyPI")),
        ("pkg:npm/%40angular/core@12.0.0", ("@angular/core", "12.0.0", "npm")),
        (
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
            ("org.apache.logging.log4j:log4j-core", "2.14.1", "Maven"),
        ),
        ("pkg:golang/github.com/gin-gonic/gin@1.6.3", ("github.com/gin-gonic/gin", "1.6.3", "Go")),
        # Composer names are vendor/package and OSV needs the full name.
        ("pkg:composer/asm89/stack-cors@1.3.0", ("asm89/stack-cors", "1.3.0", "Packagist")),
    ],
)
def test_parse_purl(purl: str, expected: tuple[str, str, str]) -> None:
    assert parse_purl(purl) == expected


def test_unknown_purl_type_is_skipped() -> None:
    assert parse_purl("pkg:conan/openssl@1.1.1") is None


def test_components_without_purl_are_dropped() -> None:
    document = {
        "bomFormat": "CycloneDX",
        "components": [
            {"type": "library", "name": "no-purl", "version": "1.0.0"},
            {"type": "library", "name": "pyyaml", "version": "5.3", "purl": "pkg:pypi/pyyaml@5.3"},
        ],
    }
    components = parse_cyclonedx(document)
    assert [component.name for component in components] == ["pyyaml"]


def test_empty_sbom_raises() -> None:
    with pytest.raises(SbomError):
        parse_cyclonedx({"bomFormat": "CycloneDX", "components": []})


def test_non_cyclonedx_raises() -> None:
    with pytest.raises(SbomError):
        parse_cyclonedx({"bomFormat": "SPDX", "components": []})


def test_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(SbomError):
        parse_sbom(tmp_path / "nope.json")

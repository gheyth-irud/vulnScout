"""CycloneDX SBOM parsing.

Syft emits CycloneDX JSON with a ``purl`` for every package. The purl gives us
both the canonical package name and the ecosystem OSV expects, so it is the
primary source of truth; components without one are skipped (they cannot be
looked up reliably).
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from .models import Component

log = logging.getLogger(__name__)

# purl type -> OSV ecosystem name
PURL_ECOSYSTEMS: dict[str, str] = {
    "pypi": "PyPI",
    "npm": "npm",
    "maven": "Maven",
    "golang": "Go",
    "cargo": "crates.io",
    "gem": "RubyGems",
    "nuget": "NuGet",
    "deb": "Debian",
    "alpine": "Alpine",
    "composer": "Packagist",
    "hex": "Hex",
    "pub": "Pub",
}


class SbomError(ValueError):
    """Raised when the input is not a usable CycloneDX document."""


def parse_sbom(path: str | Path) -> list[Component]:
    """Read a CycloneDX JSON file and return its components."""
    source = Path(path)
    if not source.exists():
        raise SbomError(f"SBOM not found: {source}")
    try:
        data = json.loads(source.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SbomError(f"{source} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise SbomError(f"{source} must contain a JSON object at the top level")
    return parse_cyclonedx(data, source=str(source))


def parse_cyclonedx(data: dict[str, Any], source: str = "SBOM") -> list[Component]:
    """Turn a parsed CycloneDX document into components."""
    bom_format = str(data.get("bomFormat") or "").strip().lower()
    if bom_format and bom_format != "cyclonedx":
        raise SbomError(f"{source} is not a CycloneDX document (bomFormat={bom_format!r})")

    entries: list[Any] = list(data.get("components") or [])
    metadata = data.get("metadata") or {}
    root_component = metadata.get("component") or {}
    entries.extend(root_component.get("components") or [])

    components: list[Component] = []
    seen: set[str] = set()
    skipped = 0

    for entry in entries:
        component = _component_from_entry(entry)
        if component is None:
            skipped += 1
            continue
        if component.key in seen:
            continue
        seen.add(component.key)
        components.append(component)

    if skipped:
        log.debug("Skipped %d component(s) without a supported purl", skipped)
    if not components:
        raise SbomError(
            f"No usable components found in {source}. "
            "Expected CycloneDX components with a purl, e.g. 'pkg:pypi/pyyaml@5.3'."
        )
    return components


def _component_from_entry(entry: Any) -> Component | None:
    if not isinstance(entry, dict):
        return None

    purl = entry.get("purl")
    name = entry.get("name")
    version = entry.get("version")

    if purl:
        parsed = parse_purl(purl)
        if parsed is None:
            return None
        purl_name, purl_version, ecosystem = parsed
        resolved_name = purl_name or name
        resolved_version = _clean_version(version or purl_version)
        if not resolved_name or not resolved_version:
            return None
        return Component(
            name=resolved_name,
            version=resolved_version,
            ecosystem=ecosystem,
            purl=purl,
        )

    return None


def parse_purl(purl: str) -> tuple[str, str, str] | None:
    """Split a purl into ``(name, version, osv_ecosystem)``.

    Handles the common shapes:
        pkg:pypi/pyyaml@5.3
        pkg:npm/%40angular/core@12.0.0
        pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1
        pkg:golang/github.com/gin-gonic/gin@1.6.3
    """
    if not isinstance(purl, str) or not purl.lower().startswith("pkg:"):
        return None

    remainder = purl[4:].split("#", 1)[0].split("?", 1)[0]
    purl_type, separator, path = remainder.partition("/")
    if not separator:
        return None

    purl_type = purl_type.lower()
    ecosystem = PURL_ECOSYSTEMS.get(purl_type)
    if ecosystem is None:
        return None

    name_part, separator, version = path.rpartition("@")
    if not separator:
        name_part, version = path, ""

    name_part = unquote(name_part).strip("/")
    if not name_part:
        return None

    if purl_type == "maven":
        name = name_part.replace("/", ":")
    elif purl_type in {"golang", "composer"} or name_part.startswith("@"):
        # Go module paths, Composer vendor/package names and scoped npm packages
        # (@scope/name) keep their prefix: OSV expects the full name.
        name = name_part
    else:
        name = name_part.rsplit("/", 1)[-1]

    return name, unquote(version), ecosystem


def _clean_version(version: Any) -> str:
    text = str(version or "").strip()
    return text.removeprefix("v")

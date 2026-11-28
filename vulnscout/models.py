"""Data models shared by the whole pipeline."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# Ordered from most to least severe; used for sorting and filtering.
PRIORITY_ORDER: tuple[str, ...] = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


@dataclass(frozen=True)
class Component:
    """One package listed in the SBOM."""

    name: str
    version: str
    ecosystem: str
    purl: str | None = None

    @property
    def key(self) -> str:
        return f"{self.name}@{self.version}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "ecosystem": self.ecosystem,
            "purl": self.purl,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Component":
        return cls(
            name=str(data.get("name", "")),
            version=str(data.get("version", "")),
            ecosystem=str(data.get("ecosystem", "")),
            purl=data.get("purl"),
        )


@dataclass
class Vulnerability:
    """A vulnerability affecting one component, before/after enrichment."""

    osv_id: str
    summary: str
    details: str = ""
    cve_id: str | None = None
    aliases: list[str] = field(default_factory=list)
    cvss: float | None = None
    cvss_vector: str | None = None
    severity: str | None = None
    epss: float | None = None
    epss_percentile: float | None = None
    kev: bool = False
    kev_date_added: str | None = None
    fixed_version: str | None = None
    references: list[str] = field(default_factory=list)

    @property
    def display_id(self) -> str:
        """CVE id when we have one, otherwise the OSV/GHSA id."""
        return self.cve_id or self.osv_id

    def to_dict(self) -> dict[str, Any]:
        return {
            "osv_id": self.osv_id,
            "cve_id": self.cve_id,
            "display_id": self.display_id,
            "summary": self.summary,
            "details": self.details,
            "aliases": self.aliases,
            "cvss": self.cvss,
            "cvss_vector": self.cvss_vector,
            "severity": self.severity,
            "epss": self.epss,
            "epss_percentile": self.epss_percentile,
            "kev": self.kev,
            "kev_date_added": self.kev_date_added,
            "fixed_version": self.fixed_version,
            "references": self.references,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Vulnerability":
        return cls(
            osv_id=str(data.get("osv_id", "")),
            summary=str(data.get("summary", "")),
            details=str(data.get("details", "")),
            cve_id=data.get("cve_id"),
            aliases=list(data.get("aliases") or []),
            cvss=data.get("cvss"),
            cvss_vector=data.get("cvss_vector"),
            severity=data.get("severity"),
            epss=data.get("epss"),
            epss_percentile=data.get("epss_percentile"),
            kev=bool(data.get("kev", False)),
            kev_date_added=data.get("kev_date_added"),
            fixed_version=data.get("fixed_version"),
            references=list(data.get("references") or []),
        )


@dataclass
class Finding:
    """A vulnerability attached to a concrete component, with its score."""

    component: Component
    vulnerability: Vulnerability
    score: float
    priority: str

    @property
    def fix_available(self) -> bool:
        return bool(self.vulnerability.fixed_version)

    def to_dict(self) -> dict[str, Any]:
        return {
            "component": self.component.to_dict(),
            "score": round(self.score, 1),
            "priority": self.priority,
            "fix_available": self.fix_available,
            **self.vulnerability.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Finding":
        return cls(
            component=Component.from_dict(data.get("component") or {}),
            vulnerability=Vulnerability.from_dict(data),
            score=float(data.get("score") or 0.0),
            priority=str(data.get("priority") or "LOW"),
        )


@dataclass
class ScanResult:
    """Everything the reporters need."""

    target: str
    sbom_path: str
    generated_at: str
    components: list[Component]
    findings: list[Finding]
    stats: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "sbom_path": self.sbom_path,
            "generated_at": self.generated_at,
            "components": [c.to_dict() for c in self.components],
            "stats": self.stats,
            "findings": [f.to_dict() for f in self.findings],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ScanResult":
        return cls(
            target=str(data.get("target", "unknown")),
            sbom_path=str(data.get("sbom_path", "")),
            generated_at=str(data.get("generated_at", "")),
            components=[Component.from_dict(c) for c in data.get("components") or []],
            findings=[Finding.from_dict(f) for f in data.get("findings") or []],
            stats=dict(data.get("stats") or {}),
        )

"""VulnScout – vulnerability intelligence for SBOMs.

Reads a CycloneDX SBOM, asks OSV which vulnerabilities affect the listed
versions, enriches them with CVSS, EPSS and CISA KEV, ranks them with an
explainable score and writes a customer-facing advisory.
"""

__version__ = "0.1.0"
__all__ = ["__version__"]

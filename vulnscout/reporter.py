"""Report generation: Markdown, JSON and PDF."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, TemplateNotFound

from . import __version__
from .models import Finding, ScanResult, Vulnerability

TEMPLATE_NAME = "advisory.md.j2"

# Keyword -> plain-language exposure note. This is the part a scanner cannot do:
# translating a CVE into "does this matter for *this* application?".
IMPACT_RULES: tuple[tuple[tuple[str, ...], str], ...] = (
    (
        ("deserial", "full_load", "unsafe_load", "pickle", "yaml.load"),
        "Only relevant if the application loads untrusted serialized data "
        "(YAML, pickle) received from users or the network; otherwise exposure is low.",
    ),
    (
        ("cross-site scripting", "xss", "html injection"),
        "Relevant if user-controlled content is rendered into web pages without escaping.",
    ),
    (
        ("denial of service", "redos", "regular expression", "resource exhaustion",
         "cpu", "memory"),
        "Mainly an availability risk: a crafted request can slow the service down or stall it.",
    ),
    (
        ("server-side request forgery", "ssrf"),
        "Relevant if the component performs outbound HTTP requests whose target comes from user input.",
    ),
    (
        ("path traversal", "directory traversal", "zip slip"),
        "Relevant if the component reads or writes files using user-supplied paths.",
    ),
    (
        ("authentication bypass", "authorization bypass", "privilege escalation",
         "access control"),
        "Relevant wherever the component makes authentication or authorization decisions.",
    ),
    (
        ("open redirect",),
        "Limited direct impact; mostly useful as a step in phishing chains.",
    ),
    (
        ("information disclosure", "information leak", "exposure of"),
        "May expose data to users who should not see it, for example via crafted requests.",
    ),
    (
        ("request smuggling", "header injection"),
        "Relevant if the component sits behind or in front of a proxy/CDN; may allow response splitting.",
    ),
)

DEFAULT_IMPACT = (
    "Relevant if the affected code path is reachable from untrusted input in this application."
)


class ReportError(RuntimeError):
    """Raised when a report format cannot be produced."""


def impact_statement(vulnerability: Vulnerability) -> str:
    haystack = f"{vulnerability.summary} {vulnerability.details}".lower()
    for keywords, statement in IMPACT_RULES:
        if any(keyword in haystack for keyword in keywords):
            return statement
    return DEFAULT_IMPACT


def fix_sentence(finding: Finding) -> str:
    fixed = finding.vulnerability.fixed_version
    name = finding.component.name
    if fixed:
        return f"Upgrade {name} to {fixed} or later."
    return (
        f"No fixed release is published for {name} yet. Track the advisory, "
        "apply the vendor mitigation or replace the component."
    )


class Reporter:
    def __init__(self, template_dir: str | Path | None = None) -> None:
        self.template_dir = Path(template_dir) if template_dir else Path(__file__).parent / "templates"
        self.env = Environment(
            loader=FileSystemLoader(str(self.template_dir)),
            trim_blocks=True,
            lstrip_blocks=True,
            autoescape=False,
            keep_trailing_newline=True,
        )

    # ------------------------------------------------------------- Markdown
    def render_markdown(self, result: ScanResult) -> str:
        try:
            template = self.env.get_template(TEMPLATE_NAME)
        except TemplateNotFound as exc:  # pragma: no cover - packaging issue
            raise ReportError(f"Advisory template not found in {self.template_dir}") from exc
        return template.render(**self.context(result))

    def context(self, result: ScanResult) -> dict[str, Any]:
        entries = [self._entry(finding) for finding in result.findings]
        return {
            "tool_version": __version__,
            "target": result.target,
            "generated_at": result.generated_at,
            "sbom_name": Path(result.sbom_path).name,
            "stats": result.stats,
            "findings": entries,
        }

    def _entry(self, finding: Finding) -> dict[str, Any]:
        vulnerability = finding.vulnerability
        fixed = vulnerability.fixed_version
        return {
            "priority": finding.priority,
            "component": f"{finding.component.name} {finding.component.version}",
            "ecosystem": finding.component.ecosystem,
            "cve": vulnerability.display_id,
            "cvss": _format_cvss(vulnerability.cvss),
            "epss": _format_epss(vulnerability.epss),
            "kev": "yes" if vulnerability.kev else "no",
            "fix": f"\u2265 {fixed}" if fixed else "—",
            "score": f"{finding.score:.1f}",
            "what": _what_sentence(vulnerability),
            "impact": impact_statement(vulnerability),
            "fix_text": fix_sentence(finding),
            "references": vulnerability.references,
            "summary": vulnerability.summary,
        }

    # ----------------------------------------------------------------- JSON
    def render_json(self, result: ScanResult) -> str:
        return json.dumps(result.to_dict(), indent=2, ensure_ascii=False)

    # -------------------------------------------------------------- writers
    def write_markdown(self, result: ScanResult, path: str | Path) -> Path:
        destination = Path(path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(self.render_markdown(result), encoding="utf-8", newline="\n")
        return destination

    def write_json(self, result: ScanResult, path: str | Path) -> Path:
        destination = Path(path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(self.render_json(result) + "\n", encoding="utf-8", newline="\n")
        return destination

    def write_pdf(self, result: ScanResult, path: str | Path) -> Path:
        destination = Path(path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        markdown = self.render_markdown(result)

        renderer = _weasyprint_renderer()
        if renderer is not None:
            renderer(markdown, destination, f"Security Advisory – {result.target}")
            return destination

        fpdf = _fpdf_module()
        if fpdf is not None:
            _render_with_fpdf(fpdf, self.context(result), destination)
            return destination

        raise ReportError(
            "PDF output needs an optional dependency: "
            "pip install 'vulnscout[pdf]' (weasyprint or fpdf2). "
            "Markdown and JSON output work without it."
        )


# --------------------------------------------------------------- formatting
def _format_cvss(value: float | None) -> str:
    return f"{value:.1f}" if value is not None else "n/a"


def _format_epss(value: float | None) -> str:
    if value is None:
        return "n/a"
    return f"{value * 100:.1f}%"


def _what_sentence(vulnerability: Vulnerability) -> str:
    summary = vulnerability.summary.strip().rstrip(".")
    detail = " ".join(vulnerability.details.split()).rstrip(".")

    if not detail:
        text = summary
    elif summary and detail.lower().startswith(summary.lower()[:60]):
        text = detail  # the detail text already opens with the summary
    else:
        text = f"{summary}. {detail}"

    text = text.rstrip(" .")
    if len(text) > 400:
        return text[:397].rstrip() + "..."
    return f"{text}."



# ------------------------------------------------------------------- PDF
def _weasyprint_renderer():  # pragma: no cover - optional dependency
    import contextlib
    import io

    # WeasyPrint prints a loud warning on import when GTK/Pango is missing;
    # that is expected on machines without native libraries, so keep it quiet.
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            from weasyprint import HTML
    except Exception:  # noqa: BLE001 - missing native libs raise OSError
        return None

    def render(markdown: str, destination: Path, title: str) -> None:
        try:
            import markdown as markdown_lib
        except ImportError:
            body = f"<pre>{_escape(markdown)}</pre>"
        else:
            body = markdown_lib.markdown(markdown, extensions=["tables"])
        html = (
            "<!doctype html><html><head><meta charset='utf-8'>"
            f"<title>{_escape(title)}</title>"
            "<style>"
            "body{font-family:DejaVu Sans,Arial,sans-serif;font-size:10pt;color:#1b1b1b;margin:24px}"
            "h1{font-size:18pt;margin:0 0 6px}h2{font-size:13pt;margin:18px 0 6px}"
            "h3{font-size:11pt;margin:14px 0 4px}"
            "table{border-collapse:collapse;width:100%;margin:8px 0}"
            "th,td{border:1px solid #ccc;padding:4px 6px;text-align:left;font-size:9pt}"
            "th{background:#f2f2f2}code{background:#f5f5f5;padding:1px 3px}"
            "blockquote{color:#555;border-left:3px solid #ddd;margin:8px 0;padding-left:8px}"
            "</style></head><body>"
            f"{body}</body></html>"
        )
        HTML(string=html).write_pdf(str(destination))

    return render


def _fpdf_module():  # pragma: no cover - optional dependency
    try:
        from fpdf import FPDF
    except ImportError:
        return None
    return FPDF


def _render_with_fpdf(fpdf_module, context: dict[str, Any], destination: Path) -> None:  # pragma: no cover
    pdf = fpdf_module(format="A4")
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.add_page()

    def write(text: str, height: float = 5.0) -> None:
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(pdf.epw, height, _latin(text), new_x="LMARGIN", new_y="NEXT")

    stats = context["stats"]

    pdf.set_font("Helvetica", "B", 16)
    write(f"Security Advisory - {context['target']}", 8)
    pdf.set_font("Helvetica", "", 9)
    write(f"Generated {context['generated_at']} by VulnScout {context['tool_version']}")
    pdf.ln(4)

    pdf.set_font("Helvetica", "B", 11)
    write("Summary", 6)
    pdf.set_font("Helvetica", "", 10)
    summary = (
        f"{stats['total']} vulnerabilities in {stats['affected_components']} of "
        f"{stats['components']} components. "
        f"{stats['counts'].get('CRITICAL', 0)} critical, {stats['counts'].get('HIGH', 0)} high, "
        f"{stats['counts'].get('MEDIUM', 0)} medium, {stats['counts'].get('LOW', 0)} low."
    )
    write(summary)
    write(f"Recommended action: {stats['action']}")
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 11)
    write("Findings", 6)
    for entry in context["findings"]:
        pdf.set_font("Helvetica", "", 9)
        write(
            f"[{entry['priority']}] {entry['component']} - {entry['cve']} "
            f"(CVSS {entry['cvss']}, EPSS {entry['epss']}, KEV {entry['kev']}) "
            f"fix: {entry['fix']}"
        )
        pdf.set_font("Helvetica", "I", 8)
        write(f"Impact for you: {entry['impact']}", 4.5)
        write(f"Fix: {entry['fix_text']}", 4.5)
        pdf.ln(2)

    pdf.output(str(destination))


def _latin(text: str) -> str:
    return (
        text.replace("\u2265", ">=")
        .replace("\u2013", "-")
        .replace("\u2014", "-")
        .replace("\u2019", "'")
        .encode("latin-1", "replace")
        .decode("latin-1")
    )


def _escape(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )

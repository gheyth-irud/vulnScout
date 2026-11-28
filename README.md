# VulnScout

**Vulnerability intelligence for SBOMs.** Give it a CycloneDX SBOM; it finds the known
vulnerabilities in your components, decides which ones actually matter, and writes a short
advisory a customer can read — plus a machine-readable result file.

[English](#english) · [Deutsch](#deutsch)

---

## English

### What it does

```
SBOM (CycloneDX JSON)
        │
        ▼
 ┌──────────────┐   ┌─────────────────────────┐
 │ sbom_parser  │──▶│ osv_client (OSV batch)  │
 └──────────────┘   └───────────┬─────────────┘
                                ▼
                    ┌─────────────────────────┐
                    │ enrich: NVD (CVSS),     │
                    │ FIRST EPSS, CISA KEV    │
                    └───────────┬─────────────┘
                                ▼
                    ┌─────────────────────────┐
                    │ prioritizer (scoring)   │
                    └───────────┬─────────────┘
                                ▼
                    ┌─────────────────────────┐
                    │ reporter: Markdown /    │
                    │ PDF / JSON              │
                    └─────────────────────────┘
        SQLite cache ── avoids repeated API calls (24 h TTL)
```

Existing scanners (Grype, Trivy) already list CVEs. VulnScout adds the two things a
vulnerability-intelligence analyst adds by hand:

1. **Prioritisation** — CVSS alone is a poor to-do list. A CVSS 7.5 issue that is already
   exploited in the wild outranks a theoretical CVSS 9.8.
2. **Plain-language exposure notes** — each finding gets an *Impact for you* line that
   explains under which conditions the issue is actually reachable.

### Quick start

```bash
git clone https://github.com/gheyth-irud/vulnScout.git
cd vulnScout
python -m venv .venv && .venv/Scripts/activate      # Windows
# source .venv/bin/activate                          # macOS / Linux
pip install -e ".[dev,pdf]"

# 1. Generate an SBOM for any project
syft dir:. -o cyclonedx-json > sbom.json

# 2. Scan it and write an advisory
vulnscout scan sbom.json --out reports --md --pdf --json
```

Sample run against the deliberately outdated demo application
(`examples/demo-flask-app/`):

```
$ vulnscout scan examples/demo-flask-app/sbom.cyclonedx.json --out reports
24 findings in 5/5 components (0 critical, 11 high, 9 medium, 4 low)

PRIORITY   SCORE  COMPONENT                VULN                CVSS  FIX
HIGH       105.5  pyyaml 5.3               CVE-2020-14343       9.8  ≥ 5.4
HIGH       104.9  pyyaml 5.3               CVE-2020-1747        9.8  ≥ 5.3.1
HIGH        93.2  jinja2 2.11.2            CVE-2025-27516       8.8  ≥ 3.1.6
...
```

The committed output of that run (`advisory_2026-11-28.md`, `.pdf`, `.json`) is in
[`examples/demo-flask-app/reports/`](examples/demo-flask-app/reports/).

### CLI

```
vulnscout scan SBOM [OPTIONS]

  -o, --out DIR              Output directory (default: reports)
      --target NAME          Name in the advisory title (default: SBOM file name)
      --md / --no-md         Markdown advisory (default: on)
      --pdf                  PDF advisory (needs the [pdf] extra)
      --json / --no-json     Machine-readable results (default: on)
      --min-priority LEVEL   Hide findings below LEVEL (CRITICAL/HIGH/MEDIUM/LOW)
      --fail-on LEVEL        Exit 1 when a finding reaches LEVEL — CI gate
      --nvd / --no-nvd       Use NVD for authoritative CVSS (default: on)
      --nvd-api-key KEY      NVD key; raises the rate limit (env: NVD_API_KEY)
      --refresh              Ignore cached API responses
      --no-cache             Do not read or write the SQLite cache

vulnscout report RESULTS.json [--out DIR] [--pdf]   # re-render saved results
vulnscout version
```

Exit codes: `0` success, `1` when `--fail-on` is triggered, `2` invalid arguments.

### Scoring

```
score = CVSS × 10  +  EPSS × 40  +  (KEV ? 30 : 0)  +  (fix available ? 5 : 0)

≥ 110 → CRITICAL      80–109 → HIGH      50–79 → MEDIUM      < 50 → LOW
```

Why these weights:

- **CVSS × 10** dominates the range (0–100) because it is the shared severity vocabulary.
- **EPSS × 40** adds up to 40 points of real exploitation probability. EPSS 0.06 is
  already 2.4 points; EPSS 0.9 would be 36 — enough to promote a medium CVE above a high one.
- **KEV + 30** is the strongest single bonus. Presence on the CISA list means it *is* being
  exploited, not that it *could* be. This is what lets a CVSS 7.5 KEV entry (75 + EPSS + 30)
  beat a CVSS 9.8 entry with EPSS 0.001 (98 + 0.04). Deliberate: an exploited medium beats a
  theoretical critical.
- **Fix available + 5** is a tie-breaker favouring findings someone can actually close today.

Thresholds are absolute rather than percentile-based so a score means the same thing across
reports. Every number is reproducible by hand — the point is to defend the ranking, not to
hide it in a model.

### Data sources

| Source | Used for | Auth |
|---|---|---|
| [OSV.dev](https://osv.dev) `/v1/querybatch` + `/v1/vulns/{id}` | which vulnerabilities affect each version, fixed versions | none |
| [NVD API 2.0](https://nvd.nist.gov/developers/vulnerabilities) | authoritative CVSS base score/vector | none (5 req/30 s) or API key (50 req/30 s) |
| [FIRST EPSS](https://www.first.org/epss/) | probability of exploitation in 30 days | none |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | confirmed exploitation in the wild | none |

All four are free. Responses are cached in SQLite (`%LOCALAPPDATA%\vulnscout\cache.db` on
Windows, `~/.cache/vulnscout/cache.db` elsewhere) — 7 days for NVD, 24 h for OSV/KEV,
12 h for EPSS. NVD requests are throttled automatically; the first run against a new SBOM
therefore takes a minute or two, later runs are instant.

### Project layout

```
vulnscout/
├── vulnscout/
│   ├── cli.py            # typer commands: scan, report, version
│   ├── pipeline.py       # orchestration
│   ├── sbom_parser.py    # CycloneDX → list[Component] (purl → ecosystem)
│   ├── osv_client.py     # batch lookup, detail fetch, fixed-version extraction
│   ├── enrich.py         # NVD, EPSS, KEV
│   ├── prioritizer.py    # scoring, sorting, summary
│   ├── reporter.py       # Markdown / JSON / PDF + impact notes
│   ├── cvss.py           # CVSS v3 base-score calculator (for OSV-only vectors)
│   ├── cache.py          # SQLite cache
│   ├── models.py         # Component, Vulnerability, Finding, ScanResult
│   └── templates/advisory.md.j2
├── tests/                # pytest + canned API fixtures (no network)
├── examples/demo-flask-app/   # vulnerable demo app, SBOM, sample advisory
└── .github/workflows/ci.yml   # tests + self-scan on every push
```

### Tests

```bash
pytest                      # 72 tests, offline; HTTP is faked per fixture
pytest --cov=vulnscout      # with coverage
```

CI runs the suite on Python 3.12 and then scans the demo SBOM for real, uploading the
advisory as a build artifact.

### Limitations

- Only CycloneDX JSON (what syft emits); SPDX is not parsed.
- Components without a `purl` are skipped — they cannot be mapped to an OSV ecosystem.
- "Impact for you" is a keyword heuristic over the advisory text, not reachability
  analysis. It narrows attention; it does not prove an issue is exploitable.
- NVD occasionally lags OSV, so a few very recent CVEs have an OSV-derived CVSS score
  until NVD catches up (the source is visible in the JSON output).
- Debian/Alpine version strings are compared with PEP 440 where possible and fall back to
  string ordering; distro revisions (`-1ubuntu2`) can therefore sort imperfectly.

### Possible extensions

- **Watch mode**: scheduled GitHub Action that opens an Issue when a *new* CVE appears for
  a tracked SBOM (continuous monitoring).
- **VEX output**: emit CycloneDX VEX with `not_affected` + justification, so downstream
  consumers can suppress accepted risks.
- **Maven/Gradle support** and a Gradle SBOM plugin demo — the parser already understands
  `pkg:maven/...` purls.

### License

MIT — see [LICENSE](LICENSE).

---

## Deutsch

### Was es macht

VulnScout liest eine CycloneDX-SBOM (z. B. von `syft`), fragt OSV nach bekannten
Schwachstellen in genau diesen Versionen, reichert sie mit CVSS (NVD), EPSS (FIRST) und
der CISA-KEV-Liste an, berechnet daraus eine eigene Priorität und schreibt daraus einen
kurzen Kunden-Hinweis als Markdown, PDF und JSON.

Der Unterschied zu Grype/Trivy: **Priorisierung und Klartext-Erklärung**. Jede Fundstelle
bekommt einen Absatz „Impact for you“, der sagt, unter welchen Bedingungen sie für diese
Anwendung überhaupt relevant ist — und eine Upgrade-Empfehlung auf die erste sichere
Version.

### Schnellstart

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv/Scripts/activate
pip install -e ".[dev,pdf]"

syft dir:. -o cyclonedx-json > sbom.json
vulnscout scan sbom.json --out reports --md --pdf --json
```

Ergebnis: `reports/advisory_<datum>.md`, `.pdf` und `vulnscout_<datum>.json`.
Ein vollständiges Beispiel liegt unter `examples/demo-flask-app/reports/`.

### Bewertungsformel

```
score = CVSS × 10 + EPSS × 40 + (KEV ? 30 : 0) + (Fix verfügbar ? 5 : 0)

≥ 110 CRITICAL · 80–109 HIGH · 50–79 MEDIUM · < 50 LOW
```

Begründung: CVSS liefert die gemeinsame Sprache (0–100 Punkte). EPSS trägt bis zu 40
Punkte echte Ausnutzungswahrscheinlichkeit bei. Der KEV-Bonus von 30 Punkten ist der
stärkste Einzelfaktor: Ein CVE auf dieser Liste wird nachweislich ausgenutzt, ein
theoretisches CVSS 9.8 mit EPSS 0.001 nicht. Deshalb gewinnt ein ausgenutztes Medium
(7.5 + KEV) gegen ein theoretisches Critical. Die 5 Punkte für einen verfügbaren Fix
bevorzugen Findings, die heute tatsächlich behebbar sind.

### Datenquellen

OSV.dev (Schwachstellen und Fix-Versionen), NVD 2.0 (CVSS), FIRST EPSS
(Ausnutzungswahrscheinlichkeit), CISA KEV (nachweislich ausgenutzt). Alle vier sind
kostenlos und ohne Schlüssel nutzbar; ein NVD-API-Key erhöht nur das Rate-Limit.
Antworten werden in SQLite zwischengespeichert, damit wiederholte Scans keine
API-Last erzeugen.

### Grenzen

Nur CycloneDX-JSON; Komponenten ohne `purl` werden übersprungen. Der „Impact“-Absatz ist
eine Heuristik über den Advisory-Text, keine Reachability-Analyse. Debian/Alpine-Versionen
werden nur grob verglichen. Die Priorisierung ist eine Entscheidungshilfe und ersetzt
keine Prüfung der Erreichbarkeit im eigenen Code.

### Lizenz

MIT — siehe [LICENSE](LICENSE).

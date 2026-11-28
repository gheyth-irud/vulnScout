"""Deliberately vulnerable demo app used as the VulnScout test subject.

The pinned versions in requirements.txt are old on purpose: they carry known
CVEs, which is what makes the sample advisory interesting. Never deploy this.

Generate a fresh SBOM for it with:
    syft dir:examples/demo-flask-app -o cyclonedx-json > examples/demo-flask-app/sbom.cyclonedx.json
"""

from __future__ import annotations

import yaml
from flask import Flask, Response, request

app = Flask(__name__)


@app.get("/")
def index() -> Response:
    name = request.args.get("name", "world")
    # Jinja2 renders user input with the template sandbox disabled in 2.11.x.
    return Response(f"<h1>Hello, {name}!</h1>", mimetype="text/html")


@app.post("/config")
def load_config() -> dict:
    """Unsafe YAML load: the exact pattern CVE-2020-14343 needs."""
    document = request.get_data(as_text=True)
    return yaml.load(document, Loader=yaml.FullLoader)


@app.get("/fetch")
def fetch() -> dict:
    """Unvalidated outbound request (SSRF-shaped pattern)."""
    import requests

    url = request.args.get("url", "https://example.com")
    return {"status": requests.get(url, timeout=3).status_code}


if __name__ == "__main__":  # pragma: no cover
    app.run(host="127.0.0.1", port=5000)

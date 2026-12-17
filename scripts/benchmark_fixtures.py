"""Offline controls for the production rule functions and score calculation."""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass
from typing import Callable

from httpx import Headers

from app.models import Finding
from app.orchestrator import compute_score_and_verdict
from app.scanners.repo_scanner import (
    audit_container_or_ci,
    audit_extension_manifest,
    audit_js_source,
    audit_mcp_or_skill,
    audit_python_ast,
)
from app.scanners.secrets import deduplicate_findings
from app.scanners.url_scanner import _check_security_headers

Audit = Callable[[str, str], list[Finding]]


@dataclass(frozen=True)
class Fixture:
    label: str
    surface: str
    artifact: str
    input: str
    expected_rules: dict[str, str | tuple[str, ...]]


def audit_headers(source: str, url: str) -> list[Finding]:
    return _check_security_headers(url, Headers(json.loads(source)))


AUDITS: dict[str, Audit] = {
    "HTTP headers": audit_headers,
    "Extension": audit_extension_manifest,
    "Container": audit_container_or_ci,
    "GitHub Actions": audit_container_or_ci,
    "MCP": audit_mcp_or_skill,
    "Python": audit_python_ast,
    "JavaScript": audit_js_source,
}

HEADERS = {
    "strict-transport-security": "max-age=31536000",
    "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
}
CORS = {"access-control-allow-origin": "*", "access-control-allow-credentials": "true"}
MANIFEST = {"manifest_version": 3, "name": "Benchmark fixture", "version": "1.0"}
DOCKER = "FROM scratch\n"
COMPOSE = "services:\n  sample:\n    image: example.invalid/fixture\n"
WORKFLOW = "name: Offline test fixture\non: pull_request\npermissions: contents: read\n"
TEST_TOKEN = "FixtureValueForLocalTestsOnly"


def headers(label: str, values: dict, **expected: str) -> Fixture:
    return Fixture(label, "HTTP headers", "https://example.invalid", json.dumps(values), expected)


def extension(label: str, values: dict, **expected: str) -> Fixture:
    return Fixture(label, "Extension", "manifest.json", json.dumps(MANIFEST | values), expected)


def mcp(label: str, values: dict, **expected: str) -> Fixture:
    return Fixture(label, "MCP", "mcp.json", json.dumps({"headers": values}), expected)


FIXTURES = [
    headers("Recommended headers present", HEADERS),
    headers("Missing HSTS", {k: v for k, v in HEADERS.items() if k != "strict-transport-security"},
            **{"hdr-missing-security-headers": "low"}),
    headers("Missing all recommended headers", {}, **{"hdr-missing-security-headers": "medium"}),
    headers("Framework header enabled", HEADERS | {"x-powered-by": "Fixture"},
            **{"hdr-x-powered-by": "low"}),
    headers("Wildcard origin with credentials", HEADERS | CORS,
            **{"hdr-cors-wildcard-creds": "high"}),
    headers("Wildcard CORS and missing headers", CORS,
            **{"hdr-cors-wildcard-creds": "high", "hdr-missing-security-headers": "medium"}),
    headers("Wildcard CORS, missing headers, and framework disclosure", CORS | {"x-powered-by": "Fixture"},
            **{"hdr-cors-wildcard-creds": "high", "hdr-missing-security-headers": "medium", "hdr-x-powered-by": "low"}),
    extension("Extension uses activeTab", {"permissions": ["activeTab"]}),
    extension("Extension can read cookies", {"permissions": ["cookies"]},
              **{"ext-risky-perms": "medium"}),
    extension("Extension requests every host", {"host_permissions": ["<all_urls>"]},
              **{"ext-all-urls": "high"}),
    extension("Extension CSP allows unsafe eval", {"content_security_policy": {"extension_pages": "script-src 'self' 'unsafe-eval'"}},
              **{"ext-weak-csp": "high"}),
    extension("Broad extension hosts and sensitive permissions",
              {"host_permissions": ["<all_urls>"], "permissions": ["cookies"]},
              **{"ext-all-urls": "high", "ext-risky-perms": "medium"}),
    extension("Broad extension hosts, CSP, and sensitive permissions",
              {"host_permissions": ["<all_urls>"], "permissions": ["cookies"],
               "content_security_policy": {"extension_pages": "script-src 'self' 'unsafe-eval'"}},
              **{"ext-all-urls": "high", "ext-risky-perms": "medium", "ext-weak-csp": "high"}),
    Fixture("Compose runs unprivileged", "Container", "compose.yml", COMPOSE + "    privileged: false",
            {}),
    Fixture("Compose runs privileged", "Container", "compose.yml", COMPOSE + "    privileged: true",
            {"compose-priv": "high"}),
    Fixture("Runtime secret reference", "Container", "Dockerfile", DOCKER + "ARG SERVICE_TOKEN",
            {}),
    Fixture("One dummy secret in image build config", "Container", "Dockerfile",
            DOCKER + f"ARG SERVICE_TOKEN={TEST_TOKEN}", {"docker-env-secret": "critical"}),
    Fixture("Two dummy secrets in image build config", "Container", "Dockerfile",
            DOCKER + f"ARG SERVICE_TOKEN={TEST_TOKEN}\nARG DATABASE_PASSWORD={TEST_TOKEN}",
            {"docker-env-secret": ("critical", "critical")}),
    Fixture("PR workflow uses a read-only token", "GitHub Actions", ".github/workflows/fixture.yml",
            WORKFLOW, {}),
    Fixture("Workflow expression in a comment", "GitHub Actions", ".github/workflows/fixture.yml",
            WORKFLOW + "# Reference: ${{ github.event.issue.title }}",
            {}),
    mcp("MCP auth uses runtime environment variable", {"Authorization": "Bearer ${MCP_API_TOKEN}"}),
    mcp("MCP has a dummy hardcoded auth value", {"Authorization": f"Bearer {TEST_TOKEN}"},
        **{"mcp-hardcoded-auth": "critical"}),
    Fixture("Python uses literal parsing", "Python", "server.py", "from ast import literal_eval\nliteral_eval('42')", {}),
    Fixture("Python evaluates a constant string", "Python", "server.py", "eval('42')", {}),
    Fixture("Python subprocess shell option", "Python", "server.py", "import subprocess\nsubprocess.run('echo sample', shell=True)",
            {"ast-py-shell": "high"}),
    Fixture("JavaScript uses explicit CORS origin", "JavaScript", "server.js", "cors({ origin: 'https://example.invalid', credentials: true })", {}),
    Fixture("JavaScript uses wildcard CORS with credentials", "JavaScript", "server.js", "cors({ origin: '*', credentials: true })",
            {"ast-js-cors-wildcard": "high"}),
    Fixture("JavaScript renders constant HTML", "JavaScript", "page.jsx", "const node = <span dangerouslySetInnerHTML={{ __html: 'Sample' }} />", {}),
]

RULE_HASH = re.compile(r"-[0-9a-f]{8}$")


def run_controlled_benchmark() -> dict:
    rows = []
    for fixture in FIXTURES:
        findings = deduplicate_findings(AUDITS[fixture.surface](fixture.input, fixture.artifact))
        score, grade, _ = compute_score_and_verdict(findings)
        rules = [
            {"rule": RULE_HASH.sub("", finding.id), "severity": finding.severity.value}
            for finding in findings
        ]
        expected = [
            {"rule": label, "severity": severity}
            for label, severities in fixture.expected_rules.items()
            for severity in ((severities,) if isinstance(severities, str) else severities)
        ]
        observed_pairs = Counter((row["rule"], row["severity"]) for row in rules)
        expected_pairs = Counter((row["rule"], row["severity"]) for row in expected)
        rows.append({
            "name": fixture.label,
            "surface": fixture.surface,
            "score": score,
            "grade": grade,
            "matches_expected": observed_pairs == expected_pairs,
            "expected_rules": expected,
            "observed_rules": rules,
        })
    return {
        "methodology": (
            "Synthetic inputs are evaluated offline with the production rule functions and score calculation. "
            "Expected labels describe the example's security risk. Disagreements show where a heuristic "
            "differs from the fixture label. Repository fetching and package registries are outside this suite."
        ),
        "total": len(rows),
        "matches_expected": sum(row["matches_expected"] for row in rows),
        "results": sorted(rows, key=lambda row: (row["score"], row["surface"], row["name"])),
    }

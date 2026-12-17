"""Reproducible public benchmark for SlopShield.

Scans a fixed set of intentionally vulnerable public repos and well-maintained
clean public repos using the exact same scanner engine as production
(`scan_github_repo` -> `deduplicate_findings` -> `compute_score_and_verdict`).

Results are reported honestly as-is without tuning rules for the benchmark.

Usage:
    python scripts/run_benchmark.py
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.models import Severity
from app.orchestrator import compute_score_and_verdict
from app.scanners.repo_scanner import scan_github_repo
from app.scanners.secrets import deduplicate_findings
from scripts.benchmark_fixtures import run_controlled_benchmark

BENCHMARK_PATH = ROOT / "benchmark" / "results.json"

VULNERABLE_REPOS = [
    ("OWASP/NodeGoat", "Intentionally vulnerable Node.js/Express app"),
    ("snyk-labs/nodejs-goof", "Snyk vulnerable Node.js sample app"),
    ("adeyosemanputra/pygoat", "Intentionally vulnerable Django/Python app"),
    ("anxolerd/dvpwa", "Damn Vulnerable Python Web Application"),
    ("harishsg993010/damn-vulnerable-MCP-server", "Damn Vulnerable MCP Server"),
    ("OWASP/WebGoat", "OWASP learning project; Java coverage is limited"),
    ("OWASP/crAPI", "Completely Ridiculous API (intentionally vulnerable)"),
    ("appsecco/dvna", "Damn Vulnerable NodeJS Application"),
    ("snoopysecurity/dvws-node", "Damn Vulnerable Web Services (Node)"),
    ("digininja/DVWA", "Damn Vulnerable Web Application"),
]

CLEAN_REPOS = [
    ("pallets/flask", "Popular Python web microframework"),
    ("psf/requests", "Popular Python HTTP library"),
    ("expressjs/express", "Popular Node.js web framework"),
    ("fastapi/fastapi", "Popular Python API framework"),
    ("jlowin/fastmcp", "Maintained Python MCP framework"),
    ("modelcontextprotocol/servers", "Official MCP reference servers"),
    ("axios/axios", "Popular JS HTTP client"),
    ("sindresorhus/got", "Popular Node.js HTTP client"),
    ("pydantic/pydantic", "Popular Python validation library"),
    ("encode/httpx", "Popular Python async HTTP client"),
]


async def scan_one(slug: str, group: str, note: str) -> dict:
    owner, repo = slug.split("/", 1)
    t0 = time.perf_counter()
    try:
        res = await scan_github_repo(owner, repo, timeout_budget=18.0)
        if not any(surface.startswith("Deep Source & Config Audit (") and "(0 files" not in surface
                   for surface in res.checked_surfaces):
            raise ValueError("No supported source or configuration files were fetched.")
        findings = deduplicate_findings(res.findings)
        score, grade, verdict = compute_score_and_verdict(findings)
        high_or_crit = [f for f in findings if f.severity in (Severity.CRITICAL, Severity.HIGH)]
        med_or_low = [f for f in findings if f.severity in (Severity.MEDIUM, Severity.LOW)]
        return {
            "repo": slug,
            "group": group,
            "note": note,
            "status": "ok",
            "score": score,
            "grade": grade,
            "verdict": verdict,
            "high_or_critical_count": len(high_or_crit),
            "medium_or_low_count": len(med_or_low),
            "flagged_high_or_critical": len(high_or_crit) > 0,
            "duration_ms": int((time.perf_counter() - t0) * 1000),
            "files_reviewed": next(
                (int(surface.split("(", 1)[1].split()[0]) for surface in res.checked_surfaces
                 if surface.startswith("Deep Source & Config Audit (")), 0),
            "branch": res.metadata.get("default_branch"),
        }
    except Exception as exc:
        return {
            "repo": slug,
            "group": group,
            "note": note,
            "status": "error",
            "error": type(exc).__name__,
            "duration_ms": int((time.perf_counter() - t0) * 1000),
        }


def summarize(rows: list[dict]) -> dict:
    ok_rows = [r for r in rows if r["status"] == "ok"]
    flagged = [r for r in ok_rows if r["flagged_high_or_critical"]]
    avg_score = round(sum(r["score"] for r in ok_rows) / len(ok_rows), 1) if ok_rows else None
    rate = round(len(flagged) / len(ok_rows), 3) if ok_rows else None
    return {
        "total": len(rows),
        "scanned_ok": len(ok_rows),
        "errors": len(rows) - len(ok_rows),
        "flagged_high_or_critical": len(flagged),
        "rate": rate,
        "average_score": avg_score,
    }


async def main() -> None:
    vuln_results: list[dict] = []
    clean_results: list[dict] = []

    print(f"Running vulnerable group ({len(VULNERABLE_REPOS)} repos)...")
    for slug, note in VULNERABLE_REPOS:
        row = await scan_one(slug, "vulnerable", note)
        vuln_results.append(row)
        print(f"  [VULN] {slug}: {row['status']} score={row.get('score')} hi/crit={row.get('high_or_critical_count')}")
        await asyncio.sleep(0.5)

    print(f"Running clean group ({len(CLEAN_REPOS)} repos)...")
    for slug, note in CLEAN_REPOS:
        row = await scan_one(slug, "clean", note)
        clean_results.append(row)
        print(f"  [CLEAN] {slug}: {row['status']} score={row.get('score')} hi/crit={row.get('high_or_critical_count')}")
        await asyncio.sleep(0.5)

    vuln_sum = summarize(vuln_results)
    clean_sum = summarize(clean_results)

    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "methodology": (
            "Each repository is scanned with SlopShield's production read-only GitHub scanner "
            "(scan_github_repo -> deduplicate_findings -> compute_score_and_verdict). "
            "Uses source and configuration only. A repo is flagged if it has at least one HIGH or CRITICAL finding. "
            "The groups are project-level labels. The flag rates are not per-finding recall or a verified false-positive rate."
        ),
        "benchmark_group_flag_rate": vuln_sum["rate"],
        "comparison_group_flag_rate": clean_sum["rate"],
        "summary": {
            "vulnerable": vuln_sum,
            "clean": clean_sum,
        },
        "results": vuln_results + clean_results,
    }

    write_results(payload)
    print(f"Flag rate (training projects): {vuln_sum['flagged_high_or_critical']}/{vuln_sum['scanned_ok']} = {vuln_sum['rate']}")
    print(f"Flag rate (comparison projects): {clean_sum['flagged_high_or_critical']}/{clean_sum['scanned_ok']} = {clean_sum['rate']}")


def write_results(payload: dict) -> None:
    payload["fixtures"] = run_controlled_benchmark()
    BENCHMARK_PATH.parent.mkdir(parents=True, exist_ok=True)
    BENCHMARK_PATH.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    fixtures = payload["fixtures"]
    print(f"{fixtures['matches_expected']}/{fixtures['total']} controlled cases matched their labels.")
    print(f"Saved {BENCHMARK_PATH}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixtures-only", action="store_true", help="Keep the public snapshot and rerun the offline cases.")
    args = parser.parse_args()
    if args.fixtures_only:
        write_results(json.loads(BENCHMARK_PATH.read_text(encoding="utf-8")))
    else:
        asyncio.run(main())

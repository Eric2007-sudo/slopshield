---
title: SlopShield
emoji: 🛡️
colorFrom: emerald
colorTo: indigo
sdk: docker
app_port: 7860
short_description: Pre-launch security & slopsquatting scanner for vibe-coded apps
---

# SlopShield

> **Vibe coded it? Ship it with confidence.**
> Built for **Merry Shipmas 2026** (Main Challenge: **Fetch.ai** · Power-Up: **Shelled AI**).

## What It Does
Vibe coding ships an MVP in 2 hours—and accidentally ships leaked API keys, public `.js.map` SourceMaps, exposed Supabase `service_role` tokens, and AI-hallucinated npm/PyPI packages just as fast.

SlopShield runs a **zero-login, read-only pre-launch audit** in seconds:
1. **Live URL X-Ray (`app/scanners/url_scanner.py`)**: SSRF-protected inspection of HTML, first-party JS bundles, exposed `.js.map` SourceMaps, HTTP security headers / CORS, and accidental `.env` / `.git/HEAD` exposures.
2. **Secret + Entropy + Supabase JWT Decoder (`app/scanners/secrets.py`)**: 15+ high-confidence credential detectors with Shannon entropy filtering, JWT role decoding (`service_role` vs `anon`), and strict redaction before storage.
3. **Live Slopsquatting Radar (`app/scanners/repo_scanner.py`)**: Queries live npm & PyPI Registry APIs (with 24h caching) to catch nonexistent hallucinated packages, newly created low-download packages, and Damerau-Levenshtein typosquats, plus Python AST & JS/TS security anti-patterns.
4. **AI Triage & Auto-Fix Loop (`app/triage.py`)**: Returns the rule-based report first. If AI triage is configured, the first valid model response enriches the summary, false-positive notes, **`FIX_PROMPT.md`**, and **`.patch`** in the background.
5. **Fetch.ai ASI:One Agent (`agent/fetch_agent.py`)**: Exposes SlopShield on ASI:One via `uAgents` Chat Protocol (`<20s` SLA).

## Quick Start

```bash
cp .env.example .env
uvicorn app.main:app --host 0.0.0.0 --port 7860 --reload
```

## Public Benchmark
Run the reproducible benchmark across security training repos and maintained comparison repos using the same production GitHub scanner:
```bash
python scripts/run_benchmark.py
```
This writes `benchmark/results.json`, which powers the **`Benchmark ↗`** modal via `GET /api/benchmark`. It measures the fraction of completed repositories with a high or critical finding. The sample does not establish finding-level recall or a false-positive rate.

The 2026-12-17 public snapshot flagged 2 of 7 completed training repositories (28.6%) and 0 of 9 completed comparison repositories. Four repositories were incomplete. Use the reviewed file count when interpreting individual scores.

SlopShield checks for leaked secrets, exposed SourceMaps, hallucinated dependencies, and risky configuration before launch. The public snapshot reports repository flag rates. Traditional SAST taint analysis is outside its scope.

The **Controlled cases** section adds 28 labeled inputs for HTTP headers, browser extensions, containers, GitHub Actions, MCP, Python, and JavaScript. The inputs run offline through the production rule functions and scoring. The table displays expected and observed rules so heuristic disagreements remain visible. Refresh the controlled cases without fetching public repositories with the command below.

```bash
python scripts/run_benchmark.py --fixtures-only
```

## Run Tests
```bash
python -m pytest -q
```

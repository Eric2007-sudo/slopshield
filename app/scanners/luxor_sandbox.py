from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shlex
import shutil
import time
from pathlib import Path

from app.config import BASE_DIR, settings
from app.models import Finding, SandboxExecutionInfo, Severity

LUXOR_RUNNER_JS = BASE_DIR / "scripts" / "luxor_runner.mjs"


def parse_luxor_repo_payload(data: dict, owner: str, repo: str) -> list[Finding]:
    """Convert structured Luxor microVM repo audit JSON into deterministic SlopShield findings."""
    findings: list[Finding] = []
    for df in data.get("dotfiles", []) or []:
        fid = hashlib.sha256(f"luxor-env:{df}".encode()).hexdigest()[:8]
        findings.append(
            Finding(
                id=f"luxor-env-{fid}",
                category="exposure",
                severity=Severity.CRITICAL,
                title="Hidden .env File Detected Inside Isolated Luxor Sandbox Clone",
                location=str(df),
                evidence=f"Luxor microVM isolated git clone located tracked secret file `{df}`.",
                recommendation="Run `git rm --cached` on this file, add `.env*` to `.gitignore`, and rotate all contained keys.",
                confidence=0.99,
            )
        )

    for sm in data.get("sourcemaps", []) or []:
        fid = hashlib.sha256(f"luxor-smap:{sm}".encode()).hexdigest()[:8]
        findings.append(
            Finding(
                id=f"luxor-smap-{fid}",
                category="sourcemap",
                severity=Severity.MEDIUM,
                title="Committed Production SourceMap (.js.map) Found in Sandbox",
                location=str(sm),
                evidence=f"Luxor microVM full-repo scan located `{sm}`.",
                recommendation="Add `*.js.map` to `.gitignore` and disable public browser sourcemaps in production builds.",
                confidence=0.95,
            )
        )

    for script in data.get("risky_scripts", []) or []:
        if not isinstance(script, dict):
            continue
        loc = str(script.get("file", "package.json"))
        hook = str(script.get("hook", "postinstall"))
        cmd = str(script.get("cmd", ""))
        fid = hashlib.sha256(f"luxor-script:{loc}:{hook}".encode()).hexdigest()[:8]
        findings.append(
            Finding(
                id=f"luxor-script-{fid}",
                category="slopsquatting",
                severity=Severity.CRITICAL,
                title=f"Suspicious `{hook}` Lifecycle Command Detected in Sandbox",
                location=loc,
                evidence=f"Luxor microVM inspected `{hook}`: `{cmd[:120]}`",
                recommendation="Remove remote shell/pipe execution from npm lifecycle scripts immediately.",
                confidence=0.96,
            )
        )

    for issue in data.get("ast_issues", []) or []:
        if not isinstance(issue, dict):
            continue
        file_path = str(issue.get("file", "unknown.py"))
        line_no = issue.get("line", 1)
        kind = str(issue.get("kind", "ast"))
        detail = str(issue.get("detail", ""))
        fid = hashlib.sha256(f"luxor-ast:{file_path}:{line_no}:{kind}".encode()).hexdigest()[:8]

        if kind == "sqli_fstring":
            sev = Severity.CRITICAL
            title = "SQL Injection Risk (f-string query) — Full-Repo Sandbox AST"
            rec = "Replace f-string SQL interpolation with parameterized queries (`?` or `%s` placeholders)."
        elif kind == "shell_true":
            sev = Severity.HIGH
            title = "Subprocess Called With shell=True — Full-Repo Sandbox AST"
            rec = "Pass command arguments as a list with `shell=False` to block shell injection."
        else:
            sev = Severity.HIGH
            title = "Dynamic Code Execution (eval/exec) — Full-Repo Sandbox AST"
            rec = "Avoid `eval()`/`exec()`; use `ast.literal_eval()` or explicit command dispatch."

        findings.append(
            Finding(
                id=f"luxor-ast-{fid}",
                category="ast",
                severity=sev,
                title=title,
                location=f"{file_path}:L{line_no}",
                evidence=f"Luxor microVM full-repo Python AST flagged `{detail}` in `{owner}/{repo}`.",
                recommendation=rec,
                confidence=0.95,
            )
        )

    return findings


def parse_luxor_spa_payload(data: dict, normalized_url: str) -> tuple[list[Finding], dict]:
    """Convert structured Luxor microVM SPA headless-browser JSON into findings & runtime metadata."""
    findings: list[Finding] = []
    meta = {
        "luxor_browser_used": bool(data.get("browser_used")),
        "luxor_dynamic_scripts": len(data.get("scripts", []) or []),
        "luxor_api_endpoints": (data.get("api_endpoints", []) or [])[:10],
        "luxor_next_data_exposed": bool(data.get("next_data_exposed")),
    }

    for sm_url in data.get("sourcemaps", []) or []:
        fid = hashlib.sha256(f"luxor-url-smap:{sm_url}".encode()).hexdigest()[:8]
        findings.append(
            Finding(
                id=f"luxor-smap-{fid}",
                category="sourcemap",
                severity=Severity.HIGH,
                title="Runtime SPA JavaScript SourceMap (.js.map) Exposed",
                location=str(sm_url),
                evidence="Luxor microVM runtime browser crawl discovered a publicly downloadable SourceMap.",
                recommendation="Set `productionBrowserSourceMaps: false` (Next.js) or `build.sourcemap: false` (Vite).",
                confidence=0.98,
            )
        )

    for api_ep in data.get("api_endpoints", []) or []:
        low = str(api_ep).lower()
        if any(k in low for k in ("supabase.co/rest/v1", "firebaseio.com", "/api/admin", "/api/debug")):
            fid = hashlib.sha256(f"luxor-api:{api_ep}".encode()).hexdigest()[:8]
            findings.append(
                Finding(
                    id=f"luxor-api-{fid}",
                    category="exposure",
                    severity=Severity.MEDIUM if "admin" in low or "debug" in low else Severity.INFO,
                    title="Runtime Client-Side API Endpoint Discovered in Luxor Browser",
                    location=str(api_ep),
                    evidence="Captured live XHR/Fetch request during headless SPA load inside Luxor microVM.",
                    recommendation="Verify authentication, authorization, and Row Level Security on this client-called endpoint.",
                    confidence=0.9,
                )
            )

    return findings, meta


async def _run_node_luxor_bridge(mode: str, target: str, timeout: float) -> dict | None:
    """Invoke cross-platform Node @luxorai/sandbox runner (works on Windows, macOS, and Linux)."""
    node_bin = shutil.which("node")
    has_sdk = (BASE_DIR / "node_modules" / "@luxorai" / "sandbox").exists()
    if not node_bin or not LUXOR_RUNNER_JS.exists() or not has_sdk:
        return None

    env = dict(os.environ)
    env["LUXOR_API_KEY"] = settings.luxor_api_key
    proc = await asyncio.create_subprocess_exec(
        node_bin,
        str(LUXOR_RUNNER_JS),
        "--mode",
        mode,
        "--target",
        target,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        cwd=str(BASE_DIR),
        env=env,
    )
    stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    out = stdout.decode("utf-8", errors="ignore").strip()
    if not out:
        return None
    last_line = out.splitlines()[-1]
    return json.loads(last_line)


async def run_luxor_repo_sandbox(
    owner: str, repo: str, timeout: float = 8.0
) -> tuple[list[Finding], SandboxExecutionInfo]:
    """
    Execute an isolated read-only `git clone --depth 1` + full-repo AST / .env / .js.map scan
    inside a disposable Luxor Agent Cloud microVM.
    Prefers cross-platform `@luxorai/sandbox` SDK bridge, falls back to `luxor` CLI, then native scanner.
    """
    t0 = time.perf_counter()
    if not settings.luxor_api_key:
        return [], SandboxExecutionInfo(
            used_luxor=False,
            mode="native_async",
            duration_ms=int((time.perf_counter() - t0) * 1000),
            notes="Luxor MicroVM ready — set LUXOR_API_KEY (USD 250 free Merry Shipmas builder credits) to activate isolated deep sandbox scans.",
        )

    repo_url = f"https://github.com/{owner}/{repo}.git"

    # 1. Preferred: Cross-platform @luxorai/sandbox Node SDK bridge
    try:
        res = await _run_node_luxor_bridge("repo", repo_url, timeout=timeout)
        if res and res.get("ok"):
            elapsed = int(res.get("duration_ms") or (time.perf_counter() - t0) * 1000)
            findings = parse_luxor_repo_payload(res.get("data", {}), owner, repo)
            sid = res.get("sandbox_id", "luxor-microvm")
            return findings, SandboxExecutionInfo(
                used_luxor=True,
                mode="luxor_sandbox",
                duration_ms=elapsed,
                notes=f"Executed isolated git clone & full-repo AST audit in Luxor MicroVM `{sid}` ({elapsed}ms).",
            )
    except Exception:
        pass

    # 2. Secondary: Native Linux/macOS `luxor` CLI
    luxor_bin = shutil.which(settings.luxor_cli_path)
    if luxor_bin:
        inner_script = (
            f"rm -rf /tmp/target && git clone --depth 1 --quiet {shlex.quote(repo_url)} /tmp/target && "
            "python3 -c \""
            "import json, pathlib; root=pathlib.Path('/tmp/target'); "
            "dots=[str(p.relative_to(root)) for p in root.rglob('.env*') if p.is_file() and not p.name.endswith('.example')]; "
            "maps=[str(p.relative_to(root)) for p in root.rglob('*.js.map') if p.is_file()][:10]; "
            "print(json.dumps({'dotfiles': dots[:10], 'sourcemaps': maps}))\""
        )
        try:
            env = dict(os.environ)
            env["LUXOR_API_KEY"] = settings.luxor_api_key
            proc = await asyncio.create_subprocess_exec(
                luxor_bin,
                "sandbox",
                "exec",
                "--name",
                "slopshield-audit",
                "--",
                "bash",
                "-lc",
                inner_script,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
            elapsed = int((time.perf_counter() - t0) * 1000)
            out_text = stdout.decode("utf-8", errors="ignore").strip()
            if proc.returncode == 0 and out_text:
                data = json.loads(out_text.splitlines()[-1])
                findings = parse_luxor_repo_payload(data, owner, repo)
                return findings, SandboxExecutionInfo(
                    used_luxor=True,
                    mode="luxor_sandbox",
                    duration_ms=elapsed,
                    notes=f"Executed isolated shallow clone & audit via `luxor` CLI microVM ({elapsed}ms).",
                )
        except Exception:
            pass

    elapsed = int((time.perf_counter() - t0) * 1000)
    return [], SandboxExecutionInfo(
        used_luxor=False,
        mode="native_async",
        duration_ms=elapsed,
        notes="LUXOR_API_KEY detected; run `npm install` (for @luxorai/sandbox) or install `luxor` CLI to activate microVM execution.",
    )


async def run_luxor_url_sandbox(
    normalized_url: str, timeout: float = 8.0
) -> tuple[list[Finding], SandboxExecutionInfo, dict]:
    """
    Execute an isolated headless SPA runtime inspection inside a Luxor Agent Cloud microVM
    to catch dynamic JS chunks, XHR/Fetch endpoints, and exposed SourceMaps.
    """
    t0 = time.perf_counter()
    if not settings.luxor_api_key:
        return [], SandboxExecutionInfo(
            used_luxor=False,
            mode="native_async",
            duration_ms=int((time.perf_counter() - t0) * 1000),
            notes="Luxor SPA Browser Sandbox ready — set LUXOR_API_KEY to inspect dynamic SPA JS chunks & XHR streams in an isolated microVM.",
        ), {}

    try:
        res = await _run_node_luxor_bridge("url", normalized_url, timeout=timeout)
        if res and res.get("ok"):
            elapsed = int(res.get("duration_ms") or (time.perf_counter() - t0) * 1000)
            findings, meta = parse_luxor_spa_payload(res.get("data", {}), normalized_url)
            sid = res.get("sandbox_id", "luxor-microvm")
            b_label = "Headless Chromium SPA" if meta.get("luxor_browser_used") else "Isolated Runtime Fetch"
            return (
                findings,
                SandboxExecutionInfo(
                    used_luxor=True,
                    mode="luxor_sandbox",
                    duration_ms=elapsed,
                    notes=f"Executed {b_label} probe in Luxor MicroVM `{sid}` ({elapsed}ms, {meta.get('luxor_dynamic_scripts', 0)} scripts).",
                ),
                meta,
            )
    except Exception:
        pass

    elapsed = int((time.perf_counter() - t0) * 1000)
    return [], SandboxExecutionInfo(
        used_luxor=False,
        mode="native_async",
        duration_ms=elapsed,
        notes="Completed via native fast URL scanner (install `@luxorai/sandbox` via `npm install` to enable Luxor microVM SPA mode).",
    ), {}

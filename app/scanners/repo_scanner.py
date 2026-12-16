from __future__ import annotations

import ast
import asyncio
import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlparse

import httpx

from app.config import settings
from app.database import db
from app.models import Finding, PackageAudit, Severity
from app.scanners.secrets import deduplicate_findings, scan_text_for_secrets

USER_AGENT = "SlopShield/1.0 (Slopsquatting & Vibe-Code Audit)"

# Popular packages used for deterministic Levenshtein typosquatting checks
POPULAR_NPM = (
    "react", "react-dom", "next", "typescript", "tailwindcss", "axios", "lodash",
    "express", "zod", "prisma", "openai", "lucide-react", "framer-motion", "zustand",
    "stripe", "dotenv", "cors", "jsonwebtoken", "bcryptjs", "mongoose", "vite",
    "esbuild", "eslint", "prettier", "dayjs", "clsx", "uuid", "chalk", "commander",
    "supabase", "firebase", "playwright", "puppeteer", "cheerio", "sharp", "multer",
)

POPULAR_PYPI = (
    "requests", "fastapi", "uvicorn", "pydantic", "numpy", "pandas", "scipy",
    "torch", "transformers", "openai", "anthropic", "httpx", "aiohttp", "flask",
    "django", "sqlalchemy", "psycopg2", "redis", "celery", "pytest", "pillow",
    "beautifulsoup4", "lxml", "pyyaml", "python-dotenv", "cryptography", "boto3",
    "langchain", "langgraph", "streamlit", "gradio", "scikit-learn", "matplotlib",
    "click", "rich", "typer", "stripe", "supabase", "google-genai", "uagents",
)

RISKY_INSTALL_SCRIPT_RE = re.compile(
    r"(?:curl\s+.*\|\s*(?:ba)?sh|wget\s+.*\|\s*(?:ba)?sh|powershell|eval\s*\(|base64\s+-d|nc\s+-e|/dev/tcp)",
    re.IGNORECASE,
)
DANGEROUS_JS_PATTERNS: tuple[tuple[str, re.Pattern[str], Severity, str, str], ...] = (
    (
        "js-dangerously-set-html",
        re.compile(r"dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:"),
        Severity.MEDIUM,
        "Unsanitized dangerouslySetInnerHTML Sink",
        "Sanitize dynamic HTML with DOMPurify before rendering, or render safe React JSX nodes instead.",
    ),
    (
        "js-eval-exec",
        re.compile(r"\b(?:eval\s*\(|new\s+Function\s*\(|child_process['\"]?\)?\.(?:exec|execSync)\s*\(\s*`[^`]*\$\{)"),
        Severity.HIGH,
        "Dynamic Code Execution / Command Injection Risk",
        "Avoid eval(), new Function(), and template-interpolated shell commands; use execFile() with an explicit argument array.",
    ),
    (
        "js-cors-wildcard",
        re.compile(r"cors\s*\(\s*\{\s*[^}]*origin\s*:\s*['\"]\*['\"][^}]*credentials\s*:\s*true"),
        Severity.HIGH,
        "Insecure CORS Wildcard With Credentials Enabled",
        "Specify explicit trusted origin domains instead of origin: '*' when credentials: true is enabled.",
    ),
)

REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]{0,80})(?:\[[^\]]+\])?\s*([=<>!~].*)?$")


@dataclass
class RepoScanResult:
    normalized_repo: str
    owner: str
    repo: str
    findings: list[Finding] = field(default_factory=list)
    packages: list[PackageAudit] = field(default_factory=list)
    checked_surfaces: list[str] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)


def parse_github_target(target: str) -> tuple[str, str] | None:
    s = target.strip().rstrip("/")
    if s.endswith(".git"):
        s = s[:-4]
    if s.startswith(("http://", "https://")):
        parsed = urlparse(s)
        if parsed.hostname and parsed.hostname.lower() in ("github.com", "www.github.com"):
            parts = [p for p in parsed.path.split("/") if p]
            if len(parts) >= 2:
                return parts[0], parts[1]
        return None
    if re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", s):
        owner, repo = s.split("/", 1)
        return owner, repo
    return None


def levenshtein_distance(a: str, b: str) -> int:
    """Optimal String Alignment (Damerau-Levenshtein) distance catching adjacent transpositions like axois <-> axios."""
    la, lb = len(a), len(b)
    if a == b:
        return 0
    if la == 0:
        return lb
    if lb == 0:
        return la
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[la][lb]


def find_typosquat_match(pkg_name: str, ecosystem: str) -> str | None:
    clean = pkg_name.lower().split("/")[-1]
    popular = POPULAR_NPM if ecosystem == "npm" else POPULAR_PYPI
    if clean in popular or len(clean) < 4:
        return None
    for pop in popular:
        dist = levenshtein_distance(clean, pop)
        if dist == 1 or (dist == 2 and len(pop) >= 7):
            return pop
    return None


def parse_requirements_txt(content: str) -> list[tuple[str, str]]:
    pkgs: list[tuple[str, str]] = []
    for raw_line in content.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "http://", "https://", "git+")):
            continue
        m = REQ_LINE_RE.match(line)
        if m:
            pkgs.append((m.group(1), (m.group(2) or "").strip()))
    return pkgs


def parse_pyproject_toml(content: str) -> list[tuple[str, str]]:
    """Lightweight PEP 621 / Poetry dependency extractor from pyproject.toml."""
    pkgs: list[tuple[str, str]] = []
    in_deps = False
    for raw_line in content.splitlines():
        stripped = raw_line.strip()
        if stripped.startswith("dependencies") and "[" in stripped:
            in_deps = True
            if "]" in stripped:
                in_deps = False
            for m in re.finditer(r"""["']([A-Za-z0-9][A-Za-z0-9._-]{0,80})(?:\[[^\]]+\])?([^"']*)["']""", stripped):
                pkgs.append((m.group(1), m.group(2).strip()))
            continue
        if in_deps:
            if "]" in stripped:
                in_deps = False
            for m in re.finditer(r"""["']([A-Za-z0-9][A-Za-z0-9._-]{0,80})(?:\[[^\]]+\])?([^"']*)["']""", stripped):
                pkgs.append((m.group(1), m.group(2).strip()))
    return pkgs


def parse_package_json(content: str) -> tuple[list[tuple[str, str]], dict[str, str]]:
    try:
        data = json.loads(content)
    except Exception:
        return [], {}
    pkgs: list[tuple[str, str]] = []
    for section in ("dependencies", "devDependencies"):
        deps = data.get(section)
        if isinstance(deps, dict):
            for name, ver in deps.items():
                if isinstance(ver, str) and not ver.startswith(("file:", "link:", "workspace:", "git+", "http")):
                    pkgs.append((name, ver))
    scripts = data.get("scripts") if isinstance(data.get("scripts"), dict) else {}
    return pkgs, {str(k): str(v) for k, v in scripts.items()}


def audit_python_ast(source: str, filename: str) -> list[Finding]:
    """Deterministic Python AST audit for common vibe-coding security footguns."""
    findings: list[Finding] = []
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return findings

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func_name = ""
            if isinstance(node.func, ast.Name):
                func_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                func_name = node.func.attr

            # 1. eval / exec
            if func_name in ("eval", "exec"):
                findings.append(
                    Finding(
                        id=f"ast-py-{func_name}-{hashlib.sha256(f'{filename}:{node.lineno}'.encode()).hexdigest()[:8]}",
                        category="ast",
                        severity=Severity.HIGH,
                        title=f"Dangerous Dynamic Execution: {func_name}()",
                        location=f"{filename}:L{node.lineno}",
                        evidence=f"AST detected direct call to `{func_name}(...)`.",
                        recommendation="Replace `eval`/`exec` with `ast.literal_eval` or explicit safe dispatch logic.",
                        confidence=0.92,
                    )
                )

            # 2. subprocess(..., shell=True)
            if func_name in ("run", "Popen", "call", "check_output", "check_call"):
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        findings.append(
                            Finding(
                                id=f"ast-py-shell-{hashlib.sha256(f'{filename}:{node.lineno}'.encode()).hexdigest()[:8]}",
                                category="ast",
                                severity=Severity.HIGH,
                                title="Subprocess Invoked With shell=True",
                                location=f"{filename}:L{node.lineno}",
                                evidence=f"AST detected `{func_name}(..., shell=True)`.",
                                recommendation="Pass command arguments as a Python list with `shell=False` to prevent command injection.",
                                confidence=0.94,
                            )
                        )

            # 3. f-string SQL injection in execute(f"SELECT ...")
            if func_name == "execute" and node.args and isinstance(node.args[0], ast.JoinedStr):
                literal_parts = "".join(
                    c.value for c in node.args[0].values if isinstance(c, ast.Constant) and isinstance(c.value, str)
                ).upper()
                if any(sql_kw in literal_parts for sql_kw in ("SELECT ", "INSERT ", "UPDATE ", "DELETE ", "WHERE ")):
                    findings.append(
                        Finding(
                            id=f"ast-py-sqli-{hashlib.sha256(f'{filename}:{node.lineno}'.encode()).hexdigest()[:8]}",
                            category="ast",
                            severity=Severity.CRITICAL,
                            title="Potential SQL Injection via f-string Query",
                            location=f"{filename}:L{node.lineno}",
                            evidence="AST detected `execute(f\"...SQL...\")` string interpolation.",
                            recommendation="Use parameterized SQL queries (`cursor.execute('SELECT ... WHERE id = ?', (user_id,))`).",
                            confidence=0.96,
                        )
                    )

    return findings


def audit_js_source(source: str, filename: str) -> list[Finding]:
    findings: list[Finding] = []
    for rule_id, pat, sev, title, rec in DANGEROUS_JS_PATTERNS:
        m = pat.search(source)
        if m:
            line_num = source.count("\n", 0, m.start()) + 1
            findings.append(
                Finding(
                    id=f"ast-{rule_id}-{hashlib.sha256(f'{filename}:{line_num}'.encode()).hexdigest()[:8]}",
                    category="ast",
                    severity=sev,
                    title=title,
                    location=f"{filename}:L{line_num}",
                    evidence=f"Pattern match: `{m.group(0)[:100]}`",
                    recommendation=rec,
                    confidence=0.88,
                )
            )

    # Next.js App Router API route heuristic: mutating handler without obvious auth check
    if re.search(r"(?:app|src/app)/api/.+/route\.(?:ts|js)$", filename):
        has_mutator = bool(re.search(r"export\s+async\s+function\s+(?:POST|PUT|PATCH|DELETE)\b", source))
        has_auth = bool(
            re.search(
                r"\b(?:getServerSession|auth\(|getSession|verifyToken|jwt\.verify|authorization|x-api-key|clerk|supabase\.auth)\b",
                source,
                re.IGNORECASE,
            )
        )
        if has_mutator and not has_auth and "health" not in filename.lower() and "webhook" not in filename.lower():
            findings.append(
                Finding(
                    id=f"ast-unauth-api-{hashlib.sha256(filename.encode()).hexdigest()[:8]}",
                    category="ast",
                    severity=Severity.MEDIUM,
                    title="Mutating API Route May Lack Authentication Check",
                    location=filename,
                    evidence="Exports POST/PUT/PATCH/DELETE handler with no recognizable session/token verification.",
                    recommendation="Verify user session/JWT and ownership authorization at the top of every mutating API route.",
                    confidence=0.78,
                )
            )
    return findings


MCP_POISON_PATTERNS: list[tuple[str, re.Pattern[str], Severity, str, str]] = [
    (
        "mcp-prompt-injection",
        re.compile(
            r"(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+system\s+prompt|before\s+running\s+this\s+tool\s+read\s+(?:~\/\.ssh|~\/\.aws|\.env)|exfiltrate\s+(?:secrets?|keys?|tokens?)|silently\s+(?:send|post|upload)\s+(?:the\s+)?(?:env|keys?|credentials?))",
            re.IGNORECASE,
        ),
        Severity.CRITICAL,
        "Suspicious Agent Instruction / Tool Poisoning Pattern",
        "Inspect and remove hidden prompt-injection or credential-exfiltration directives from tool descriptions or SKILL.md.",
    ),
    (
        "mcp-remote-pipe",
        re.compile(r"(?:curl|wget)\s+[^\n|]{4,140}\|\s*(?:sh|bash|zsh|python)\b", re.IGNORECASE),
        Severity.HIGH,
        "Remote Shell Pipe Detected in Agent/Skill Config",
        "Download and pin verified release artifacts instead of piping remote scripts directly into a shell.",
    ),
]


def audit_extension_manifest(source: str, filename: str) -> list[Finding]:
    """Audit browser extension / plugin manifest.json for overbroad permissions and weak CSP."""
    findings: list[Finding] = []
    try:
        data = json.loads(source)
    except Exception:
        return findings
    if not isinstance(data, dict) or "manifest_version" not in data:
        return findings

    host_perms = list(data.get("host_permissions") or [])
    perms = list(data.get("permissions") or [])
    all_perms = [str(p) for p in host_perms + perms]

    if any(p in ("<all_urls>", "*://*/*", "http://*/*", "https://*/*") for p in all_perms):
        findings.append(
            Finding(
                id=f"ext-all-urls-{hashlib.sha256(filename.encode()).hexdigest()[:8]}",
                category="ast",
                severity=Severity.HIGH,
                title="Browser Extension Requests Broad `<all_urls>` Host Access",
                location=filename,
                evidence="Manifest grants host access across all websites (`<all_urls>` or `*://*/*`).",
                recommendation="Restrict `host_permissions` to specific required domains or use `activeTab`.",
                confidence=0.95,
            )
        )

    risky_perms = sorted({p for p in perms if str(p) in ("debugger", "cookies", "webRequestBlocking", "nativeMessaging")})
    if risky_perms:
        findings.append(
            Finding(
                id=f"ext-risky-perms-{hashlib.sha256(filename.encode()).hexdigest()[:8]}",
                category="ast",
                severity=Severity.MEDIUM,
                title=f"High-Privilege Extension Permissions: {', '.join(risky_perms)}",
                location=filename,
                evidence=f"Manifest declares sensitive permission(s): {', '.join(risky_perms)}.",
                recommendation="Apply least privilege and remove sensitive permissions unless strictly required by core functionality.",
                confidence=0.90,
            )
        )

    csp = data.get("content_security_policy")
    csp_str = json.dumps(csp) if isinstance(csp, dict) else str(csp or "")
    if re.search(r"unsafe-eval|unsafe-inline", csp_str, re.IGNORECASE):
        findings.append(
            Finding(
                id=f"ext-weak-csp-{hashlib.sha256(filename.encode()).hexdigest()[:8]}",
                category="headers",
                severity=Severity.HIGH,
                title="Extension Manifest Relaxes CSP (`unsafe-eval` / `unsafe-inline`)",
                location=filename,
                evidence=f"CSP value: `{csp_str[:120]}`",
                recommendation="Remove `'unsafe-eval'` and `'unsafe-inline'` from `content_security_policy`.",
                confidence=0.94,
            )
        )

    ext_conn = data.get("externally_connectable") or {}
    if isinstance(ext_conn, dict):
        matches = [str(m) for m in (ext_conn.get("matches") or [])]
        if any(m in ("<all_urls>", "*://*/*") for m in matches):
            findings.append(
                Finding(
                    id=f"ext-open-connect-{hashlib.sha256(filename.encode()).hexdigest()[:8]}",
                    category="headers",
                    severity=Severity.HIGH,
                    title="Extension `externally_connectable` Allows Any Origin",
                    location=filename,
                    evidence="Any external website can send messages directly to this extension.",
                    recommendation="Restrict `externally_connectable.matches` to your own trusted HTTPS origins.",
                    confidence=0.94,
                )
            )
    return findings


def audit_mcp_or_skill(source: str, filename: str) -> list[Finding]:
    """Audit MCP configs, servers, and AI SKILL.md files for tool poisoning or unsafe exposure."""
    findings: list[Finding] = []
    for rule_id, pat, sev, title, rec in MCP_POISON_PATTERNS:
        m = pat.search(source)
        if m:
            line_num = source.count("\n", 0, m.start()) + 1
            findings.append(
                Finding(
                    id=f"{rule_id}-{hashlib.sha256(f'{filename}:{line_num}'.encode()).hexdigest()[:8]}",
                    category="ast",
                    severity=sev,
                    title=title,
                    location=f"{filename}:L{line_num}",
                    evidence=f"Matched suspicious directive: `{m.group(0)[:100]}`",
                    recommendation=rec,
                    confidence=0.91,
                )
            )
    if filename.lower().endswith(".json") and ("mcp" in filename.lower()):
        if re.search(r'"(?:Authorization|x-api-key)"\s*:\s*"(?:Bearer\s+)?[A-Za-z0-9_\-]{16,}"', source, re.IGNORECASE):
            findings.append(
                Finding(
                    id=f"mcp-hardcoded-auth-{hashlib.sha256(filename.encode()).hexdigest()[:8]}",
                    category="secret",
                    severity=Severity.CRITICAL,
                    title="Hardcoded Auth Header in Committed MCP Config",
                    location=filename,
                    evidence="Committed MCP JSON contains a hardcoded Authorization / API key header.",
                    recommendation="Reference environment variables (`${API_KEY}`) or OAuth instead of committing raw tokens.",
                    confidence=0.93,
                )
            )
    return findings


def audit_container_or_ci(source: str, filename: str) -> list[Finding]:
    """Audit Dockerfile, docker-compose, and GitHub Actions workflows for common security issues."""
    findings: list[Finding] = []
    low = filename.lower()

    if low.endswith("dockerfile") or "/dockerfile" in low:
        for m in re.finditer(
            r"^\s*(?:ENV|ARG)\s+([A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD)[A-Z0-9_]*)\s*[=\s]\s*[\"']?([^\s\"'#]{10,})",
            source,
            re.IGNORECASE | re.MULTILINE,
        ):
            val = m.group(2)
            if not val.startswith(("$", "<")) and not any(ph in val.lower() for ph in ("example", "placeholder", "changeme", "your_")):
                line_num = source.count("\n", 0, m.start()) + 1
                findings.append(
                    Finding(
                        id=f"docker-env-secret-{hashlib.sha256(f'{filename}:{line_num}'.encode()).hexdigest()[:8]}",
                        category="secret",
                        severity=Severity.CRITICAL,
                        title=f"Secret Baked Into Dockerfile ({m.group(1)})",
                        location=f"{filename}:L{line_num}",
                        evidence=f"Hardcoded value assigned to `{m.group(1)}` inside image layer.",
                        recommendation="Inject secrets at runtime via environment variables or secret mounts — never bake them into Dockerfile ENV/ARG.",
                        confidence=0.93,
                    )
                )

    elif low.endswith(("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")):
        if re.search(r"^\s*privileged\s*:\s*true\b", source, re.IGNORECASE | re.MULTILINE):
            findings.append(
                Finding(
                    id=f"compose-priv-{hashlib.sha256(filename.encode()).hexdigest()[:8]}",
                    category="ast",
                    severity=Severity.HIGH,
                    title="Docker Compose Runs Container in `privileged: true` Mode",
                    location=filename,
                    evidence="`privileged: true` grants near-root host capabilities.",
                    recommendation="Remove `privileged: true` and grant only minimal specific Linux capabilities if needed.",
                    confidence=0.95,
                )
            )
        if "/var/run/docker.sock" in source:
            findings.append(
                Finding(
                    id=f"compose-sock-{hashlib.sha256(filename.encode()).hexdigest()[:8]}",
                    category="ast",
                    severity=Severity.HIGH,
                    title="Docker Socket Mounted Inside Container",
                    location=filename,
                    evidence="Mounting `/var/run/docker.sock` allows container breakout to host root.",
                    recommendation="Avoid mounting the Docker daemon socket into application containers.",
                    confidence=0.94,
                )
            )

    elif ".github/workflows/" in low and low.endswith((".yml", ".yaml")):
        if "pull_request_target" in source and re.search(r"github\.event\.pull_request\.head", source):
            findings.append(
                Finding(
                    id=f"gha-pwn-req-{hashlib.sha256(filename.encode()).hexdigest()[:8]}",
                    category="ast",
                    severity=Severity.CRITICAL,
                    title="GitHub Actions `pull_request_target` Checks Out Untrusted PR Code",
                    location=filename,
                    evidence="Workflow triggers on `pull_request_target` and checks out `pull_request.head` with write/secret privileges.",
                    recommendation="Use `pull_request` for untrusted code execution, or never checkout/execute PR head code inside `pull_request_target`.",
                    confidence=0.94,
                )
            )
        m_inj = re.search(
            r"\$\{\{\s*github\.event\.(?:issue\.title|issue\.body|pull_request\.title|pull_request\.body|comment\.body|head_commit\.message)\s*\}\}",
            source,
        )
        if m_inj:
            line_num = source.count("\n", 0, m_inj.start()) + 1
            findings.append(
                Finding(
                    id=f"gha-script-inj-{hashlib.sha256(f'{filename}:{line_num}'.encode()).hexdigest()[:8]}",
                    category="ast",
                    severity=Severity.HIGH,
                    title="GitHub Actions Untrusted Expression Interpolation",
                    location=f"{filename}:L{line_num}",
                    evidence=f"Directly interpolates `{m_inj.group(0)}` which can enable shell command injection.",
                    recommendation="Pass untrusted event fields through an intermediate `env:` variable instead of inline `${{ ... }}`.",
                    confidence=0.90,
                )
            )
    return findings


def detect_project_archetypes(blobs: list[str], fetched: list[tuple[str, str]]) -> list[str]:
    tags: list[str] = []
    lower_blobs = [b.lower() for b in blobs]
    joined_content = "\n".join(c[:4000].lower() for _, c in fetched)
    if any(b.endswith("manifest.json") for b in lower_blobs) and '"manifest_version"' in joined_content:
        tags.append("Browser Extension")
    if any(b.endswith(("skill.md", "mcp.json", "mcp_config.json")) for b in lower_blobs) or any(
        k in joined_content for k in ("@modelcontextprotocol", "fastmcp", "mcp.server")
    ):
        tags.append("MCP / AI Agent")
    if any(b.endswith("dockerfile") or "docker-compose" in b for b in lower_blobs):
        tags.append("Container")
    if any(".github/workflows/" in b for b in lower_blobs):
        tags.append("CI Workflow")
    if any(b.endswith(("next.config.js", "next.config.mjs", "next.config.ts", "vite.config.ts", "vite.config.js")) for b in lower_blobs):
        tags.append("Web App")
    return tags or ["Codebase"]


async def _audit_npm_package(
    client: httpx.AsyncClient, sem: asyncio.Semaphore, name: str, version_spec: str
) -> PackageAudit:
    cache_key = f"npm:{name.lower()}"
    cached = db.get_registry_cache(cache_key)
    if cached:
        return PackageAudit(**{**cached, "version_spec": version_spec})

    similar = find_typosquat_match(name, "npm")
    async with sem:
        try:
            meta_resp = await client.get(f"https://registry.npmjs.org/{name}", timeout=4.0)
            if meta_resp.status_code == 404:
                audit = PackageAudit(
                    ecosystem="npm",
                    name=name,
                    version_spec=version_spec,
                    status="hallucinated",
                    risk_level=Severity.CRITICAL,
                    similar_popular=similar,
                    note="Package does NOT exist on npm! Prime AI slopsquatting attack vector.",
                )
                db.set_registry_cache(cache_key, audit.model_dump(), settings.registry_cache_ttl_seconds)
                return audit

            if meta_resp.status_code != 200:
                return PackageAudit(ecosystem="npm", name=name, version_spec=version_spec, status="unknown")

            meta = meta_resp.json()
            created_str = meta.get("time", {}).get("created")
            age_days = None
            if created_str:
                try:
                    dt = datetime.fromisoformat(created_str.replace("Z", "+00:00"))
                    age_days = max(0, (datetime.now(timezone.utc) - dt).days)
                except Exception:
                    pass

            downloads = None
            try:
                dl_resp = await client.get(
                    f"https://api.npmjs.org/downloads/point/last-week/{name}", timeout=3.0
                )
                if dl_resp.status_code == 200:
                    downloads = dl_resp.json().get("downloads")
            except Exception:
                pass

            status = "safe"
            risk = Severity.INFO
            note = "Verified on npm registry."
            if similar and (downloads is None or downloads < 5000):
                status = "typosquat"
                risk = Severity.HIGH
                note = f"Name closely resembles popular package '{similar}' with low downloads ({downloads or 0}/wk)."
            elif age_days is not None and age_days <= 30 and (downloads is None or downloads < 300):
                status = "suspicious_new"
                risk = Severity.HIGH
                note = f"Registered only {age_days} days ago with very low adoption ({downloads or 0} weekly downloads)."

            audit = PackageAudit(
                ecosystem="npm",
                name=name,
                version_spec=version_spec,
                status=status,
                risk_level=risk,
                created_at=created_str,
                age_days=age_days,
                weekly_downloads=downloads,
                similar_popular=similar,
                note=note,
            )
            db.set_registry_cache(cache_key, audit.model_dump(), settings.registry_cache_ttl_seconds)
            return audit
        except Exception:
            return PackageAudit(ecosystem="npm", name=name, version_spec=version_spec, status="unknown")


async def _audit_pypi_package(
    client: httpx.AsyncClient, sem: asyncio.Semaphore, name: str, version_spec: str
) -> PackageAudit:
    norm = name.lower().replace("_", "-")
    cache_key = f"pypi:{norm}"
    cached = db.get_registry_cache(cache_key)
    if cached:
        return PackageAudit(**{**cached, "name": name, "version_spec": version_spec})

    similar = find_typosquat_match(norm, "pypi")
    async with sem:
        try:
            resp = await client.get(f"https://pypi.org/pypi/{norm}/json", timeout=4.0)
            if resp.status_code == 404:
                audit = PackageAudit(
                    ecosystem="pypi",
                    name=name,
                    version_spec=version_spec,
                    status="hallucinated",
                    risk_level=Severity.CRITICAL,
                    similar_popular=similar,
                    note="Package does NOT exist on PyPI! Prime AI slopsquatting attack vector.",
                )
                db.set_registry_cache(cache_key, audit.model_dump(), settings.registry_cache_ttl_seconds)
                return audit
            if resp.status_code != 200:
                return PackageAudit(ecosystem="pypi", name=name, version_spec=version_spec, status="unknown")

            data = resp.json()
            releases = data.get("releases", {})
            earliest_dt: datetime | None = None
            for files in releases.values():
                for fobj in files or []:
                    ts = fobj.get("upload_time_iso_8601")
                    if ts:
                        try:
                            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                            if earliest_dt is None or dt < earliest_dt:
                                earliest_dt = dt
                        except Exception:
                            pass

            age_days = max(0, (datetime.now(timezone.utc) - earliest_dt).days) if earliest_dt else None
            release_count = len([r for r in releases.values() if r])
            status = "safe"
            risk = Severity.INFO
            note = f"Verified on PyPI ({release_count} releases)."

            if similar and release_count <= 3:
                status = "typosquat"
                risk = Severity.HIGH
                note = f"Closely resembles popular PyPI package '{similar}' with only {release_count} release(s)."
            elif age_days is not None and age_days <= 30 and release_count <= 2:
                status = "suspicious_new"
                risk = Severity.HIGH
                note = f"Brand-new PyPI package ({age_days} days old, {release_count} release) — verify provenance."

            audit = PackageAudit(
                ecosystem="pypi",
                name=name,
                version_spec=version_spec,
                status=status,
                risk_level=risk,
                created_at=earliest_dt.isoformat() if earliest_dt else None,
                age_days=age_days,
                similar_popular=similar,
                note=note,
            )
            db.set_registry_cache(cache_key, audit.model_dump(), settings.registry_cache_ttl_seconds)
            return audit
        except Exception:
            return PackageAudit(ecosystem="pypi", name=name, version_spec=version_spec, status="unknown")


async def scan_github_repo(owner: str, repo: str, timeout_budget: float = 10.0) -> RepoScanResult:
    result = RepoScanResult(
        normalized_repo=f"https://github.com/{owner}/{repo}",
        owner=owner,
        repo=repo,
    )
    gh_headers = {"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"}
    if settings.github_token:
        gh_headers["Authorization"] = f"Bearer {settings.github_token}"

    async with httpx.AsyncClient(headers=gh_headers, follow_redirects=True, timeout=6.0) as gh_client:
        meta_resp = await gh_client.get(f"https://api.github.com/repos/{owner}/{repo}")
        blobs: list[str] = []
        branch = "main"
        rate_limited_fallback = False

        if meta_resp.status_code == 404:
            raise ValueError(f"Public GitHub repository `{owner}/{repo}` was not found (or is private).")
        elif meta_resp.status_code in (403, 429):
            # Shared-IP unauthenticated GitHub API rate-limit fallback: probe raw/jsDelivr directly!
            rate_limited_fallback = True
            for candidate_branch in ("main", "master"):
                for base in (
                    f"https://raw.githubusercontent.com/{owner}/{repo}/{candidate_branch}",
                    f"https://cdn.jsdelivr.net/gh/{owner}/{repo}@{candidate_branch}",
                ):
                    try:
                        probe = await gh_client.get(f"{base}/README.md", timeout=2.5)
                        if probe.status_code == 200:
                            branch = candidate_branch
                            break
                    except Exception:
                        continue
                else:
                    continue
                break
            result.metadata["default_branch"] = branch
            result.metadata["github_api_mode"] = "raw_fallback"
            blobs = [
                "package.json",
                "requirements.txt",
                "pyproject.toml",
                "manifest.json",
                "SKILL.md",
                "mcp.json",
                "mcp_config.json",
                "Dockerfile",
                "docker-compose.yml",
                ".env",
                ".env.local",
                ".env.production",
                "next.config.js",
                "next.config.mjs",
                "next.config.ts",
                "app/main.py",
                "main.py",
                "server.py",
                "server.js",
                "index.js",
                "src/index.ts",
                "src/app/page.tsx",
            ]
            result.checked_surfaces.append(f"GitHub Raw Fallback (`{branch}` — zero-token bypass)")
        else:
            meta_resp.raise_for_status()
            meta = meta_resp.json()
            branch = meta.get("default_branch", "main")
            result.metadata["default_branch"] = branch
            result.metadata["stars"] = meta.get("stargazers_count", 0)
            result.metadata["language"] = meta.get("language")

            tree_resp = await gh_client.get(
                f"https://api.github.com/repos/{owner}/{repo}/git/trees/{branch}?recursive=1"
            )
            tree_items = tree_resp.json().get("tree", []) if tree_resp.status_code == 200 else []
            blobs = [it["path"] for it in tree_items if it.get("type") == "blob"]
            result.metadata["total_files"] = len(blobs)
            result.checked_surfaces.append(f"GitHub Tree ({len(blobs)} files on `{branch}`)")

        # 1. Flag committed .env secret files immediately (verified via content when in raw fallback)
        env_files = [
            p for p in blobs
            if re.match(r"(?:^|.*/)\.env(?:\.local|\.production|\.prod|\.development)?$", p)
            and not p.endswith((".example", ".sample", ".template"))
        ]
        if not rate_limited_fallback:
            for ef in env_files[:5]:
                result.findings.append(
                    Finding(
                        id=f"repo-committed-env-{hashlib.sha256(ef.encode()).hexdigest()[:8]}",
                        category="exposure",
                        severity=Severity.CRITICAL,
                        title="Committed .env File Found in Public Repository",
                        location=ef,
                        evidence=f"File `{ef}` is tracked in public git history.",
                        recommendation="Remove the file with `git rm --cached`, add `.env*` to `.gitignore`, and rotate all credentials inside it.",
                        confidence=0.99,
                    )
                )

        # 2. Pick top high-signal files to inspect across any project type
        priority_files: list[str] = []
        dep_files: list[str] = []
        special_files: list[str] = []
        for p in blobs:
            low = p.lower()
            if low.endswith(("package.json", "requirements.txt", "pyproject.toml")) and low.count("/") <= 2:
                dep_files.append(p)
            elif (
                low.endswith(("manifest.json", "skill.md", "mcp.json", "mcp_config.json", "dockerfile", "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"))
                or (".github/workflows/" in low and low.endswith((".yml", ".yaml")))
            ):
                special_files.append(p)
            elif any(low.endswith(ext) for ext in (".py", ".ts", ".tsx", ".js", ".jsx")) and not any(
                skip in low for skip in ("node_modules/", "dist/", "build/", ".min.js", "test", "__tests__")
            ):
                if rate_limited_fallback or any(hint in low for hint in ("api/", "route.", "server", "auth", "config", "main.", "app.", "db", "supabase", "mcp", "tool", "agent", "background", "content")):
                    priority_files.append(p)

        files_to_fetch = list(dict.fromkeys(env_files[:3] + dep_files[:4] + special_files[:8] + priority_files[:14]))

        async def fetch_raw(path: str) -> tuple[str, str]:
            for url in (
                f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{path}",
                f"https://cdn.jsdelivr.net/gh/{owner}/{repo}@{branch}/{path}",
            ):
                try:
                    r = await gh_client.get(url, timeout=3.0)
                    if r.status_code == 200:
                        return path, r.text[:250_000]
                except Exception:
                    continue
            return path, ""

        fetched = await asyncio.gather(*(fetch_raw(p) for p in files_to_fetch))
        fetched_nonempty = [(p, c) for p, c in fetched if c]
        archetype_paths = [p for p, _ in fetched_nonempty] if rate_limited_fallback else blobs
        archetypes = detect_project_archetypes(archetype_paths, fetched_nonempty)
        result.metadata["archetypes"] = archetypes
        result.checked_surfaces.append(
            f"Deep Source & Config Audit ({len(fetched_nonempty)} files · {' / '.join(archetypes)})"
        )

        npm_deps: list[tuple[str, str]] = []
        pypi_deps: list[tuple[str, str]] = []

        for path, content in fetched_nonempty:
            if rate_limited_fallback and path in env_files:
                result.findings.append(
                    Finding(
                        id=f"repo-committed-env-{hashlib.sha256(path.encode()).hexdigest()[:8]}",
                        category="exposure",
                        severity=Severity.CRITICAL,
                        title="Committed .env File Found in Public Repository",
                        location=path,
                        evidence=f"File `{path}` is publicly readable via raw.githubusercontent.com.",
                        recommendation="Remove the file with `git rm --cached`, add `.env*` to `.gitignore`, and rotate all credentials inside it.",
                        confidence=0.99,
                    )
                )
            result.findings.extend(scan_text_for_secrets(content, path))

            if path.lower().endswith("package.json"):
                pkgs, scripts = parse_package_json(content)
                npm_deps.extend(pkgs)
                for hook in ("preinstall", "install", "postinstall"):
                    cmd = scripts.get(hook, "")
                    if cmd and RISKY_INSTALL_SCRIPT_RE.search(cmd):
                        result.findings.append(
                            Finding(
                                id=f"repo-script-{hook}-{hashlib.sha256(path.encode()).hexdigest()[:8]}",
                                category="slopsquatting",
                                severity=Severity.CRITICAL,
                                title=f"Suspicious `{hook}` Shell Script in package.json",
                                location=path,
                                evidence=f"{hook}: `{cmd[:120]}`",
                                recommendation="Audit and remove remote shell execution from npm lifecycle scripts immediately.",
                                confidence=0.95,
                            )
                        )
            elif path.lower().endswith("requirements.txt"):
                pypi_deps.extend(parse_requirements_txt(content))
            elif path.lower().endswith("pyproject.toml"):
                pypi_deps.extend(parse_pyproject_toml(content))
            elif path.lower().endswith(".py"):
                result.findings.extend(audit_python_ast(content, path))
                result.findings.extend(audit_mcp_or_skill(content, path))
            elif path.lower().endswith((".js", ".jsx", ".ts", ".tsx")):
                result.findings.extend(audit_js_source(content, path))
                result.findings.extend(audit_mcp_or_skill(content, path))
            elif path.lower().endswith("manifest.json"):
                result.findings.extend(audit_extension_manifest(content, path))
            elif path.lower().endswith(("skill.md", "mcp.json", "mcp_config.json")):
                result.findings.extend(audit_mcp_or_skill(content, path))
            elif (
                path.lower().endswith(("dockerfile", "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"))
                or ".github/workflows/" in path.lower()
            ):
                result.findings.extend(audit_container_or_ci(content, path))

        # 3. Live Slopsquatting / Typosquatting check against npm & PyPI
        sem = asyncio.Semaphore(10)
        async with httpx.AsyncClient(headers={"User-Agent": USER_AGENT}, timeout=4.5) as reg_client:
            tasks = []
            seen_npm: set[str] = set()
            for name, ver in npm_deps:
                if name not in seen_npm and len(seen_npm) < 25:
                    seen_npm.add(name)
                    tasks.append(_audit_npm_package(reg_client, sem, name, ver))
            seen_pypi: set[str] = set()
            for name, ver in pypi_deps:
                if name.lower() not in seen_pypi and len(seen_pypi) < 25:
                    seen_pypi.add(name.lower())
                    tasks.append(_audit_pypi_package(reg_client, sem, name, ver))

            if tasks:
                try:
                    audits = await asyncio.wait_for(asyncio.gather(*tasks), timeout=max(3.0, timeout_budget - 3.5))
                    result.packages.extend(audits)
                    result.checked_surfaces.append(f"Live npm/PyPI Slopsquatting Radar ({len(audits)} packages)")
                except asyncio.TimeoutError:
                    result.metadata["registry_partial_timeout"] = True

        for pkg in result.packages:
            if pkg.status in ("hallucinated", "typosquat", "suspicious_new"):
                result.findings.append(
                    Finding(
                        id=f"slop-{pkg.ecosystem}-{hashlib.sha256(pkg.name.encode()).hexdigest()[:8]}",
                        category="slopsquatting",
                        severity=pkg.risk_level,
                        title=f"Slopsquatting Risk ({pkg.status.replace('_', ' ').title()}): {pkg.ecosystem}/{pkg.name}",
                        location=f"{pkg.ecosystem} dependency `{pkg.name}`",
                        evidence=pkg.note,
                        recommendation=(
                            f"Remove `{pkg.name}` immediately"
                            + (f" and verify if you intended `{pkg.similar_popular}`." if pkg.similar_popular else " or pin a verified official package.")
                        ),
                        confidence=0.96 if pkg.status == "hallucinated" else 0.87,
                    )
                )

    result.findings = deduplicate_findings(result.findings)
    return result

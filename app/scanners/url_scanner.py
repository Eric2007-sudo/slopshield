from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import re
import socket
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup

from app.models import Finding, Severity
from app.scanners.secrets import deduplicate_findings, scan_text_for_secrets

USER_AGENT = "SlopShield/1.0 (Read-Only Security Audit; https://app.merryshipmas.com)"

SUPABASE_URL_RE = re.compile(r"https://[a-z0-9]{15,30}\.supabase\.co")
SOURCEMAP_COMMENT_RE = re.compile(r"//[#@]\s*sourceMappingURL=([^\s'\"`]+)")
ENV_LINE_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,40}=.{2,}$", re.MULTILINE)


@dataclass
class UrlScanResult:
    normalized_url: str
    findings: list[Finding] = field(default_factory=list)
    checked_surfaces: list[str] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)


def validate_public_url(raw_url: str) -> str:
    """Normalize and guard against SSRF toward private/loopback/link-local hosts."""
    url = raw_url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Invalid URL. Please provide a public http(s) URL.")

    hostname = parsed.hostname.lower()
    if hostname in ("localhost", "0.0.0.0", "metadata.google.internal"):
        raise ValueError("Scanning localhost or internal metadata endpoints is blocked for safety.")

    # Resolve IP and block private/loopback/reserved ranges (SSRF guardrail)
    try:
        infos = socket.getaddrinfo(hostname, parsed.port or (443 if parsed.scheme == "https" else 80))
        for info in infos:
            ip_str = info[4][0]
            ip = ipaddress.ip_address(ip_str)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                raise ValueError(f"Blocked non-public IP target ({hostname}). SlopShield only scans public websites.")
    except socket.gaierror:
        # Allow callers in offline test environments to handle network errors cleanly
        pass

    return url


def _check_security_headers(url: str, headers: httpx.Headers) -> list[Finding]:
    findings: list[Finding] = []
    h = {k.lower(): v for k, v in headers.items()}

    acao = h.get("access-control-allow-origin", "")
    acac = h.get("access-control-allow-credentials", "").lower()
    if acao.strip() == "*" and acac == "true":
        findings.append(
            Finding(
                id="hdr-cors-wildcard-creds",
                category="headers",
                severity=Severity.HIGH,
                title="Permissive CORS Wildcard With Credentials",
                location=url,
                evidence="Access-Control-Allow-Origin: * combined with Access-Control-Allow-Credentials: true",
                recommendation="Replace wildcard CORS with an explicit allowlist of trusted origins.",
                confidence=0.98,
            )
        )

    missing: list[str] = []
    if url.startswith("https://") and "strict-transport-security" not in h:
        missing.append("Strict-Transport-Security (HSTS)")
    if "content-security-policy" not in h:
        missing.append("Content-Security-Policy (CSP)")
    if "x-content-type-options" not in h:
        missing.append("X-Content-Type-Options: nosniff")
    if "x-frame-options" not in h and "frame-ancestors" not in h.get("content-security-policy", ""):
        missing.append("X-Frame-Options / frame-ancestors")

    if missing:
        sev = Severity.MEDIUM if len(missing) >= 3 else Severity.LOW
        findings.append(
            Finding(
                id="hdr-missing-security-headers",
                category="headers",
                severity=sev,
                title=f"Missing {len(missing)} Recommended Security Headers",
                location=url,
                evidence="Missing: " + ", ".join(missing),
                recommendation=(
                    "Configure security headers in `next.config.js`, `vercel.json`, or your reverse proxy "
                    "(HSTS, CSP, X-Content-Type-Options: nosniff, X-Frame-Options: DENY)."
                ),
                confidence=0.95,
            )
        )

    powered = h.get("x-powered-by")
    if powered:
        findings.append(
            Finding(
                id="hdr-x-powered-by",
                category="headers",
                severity=Severity.LOW,
                title="Framework Fingerprint Exposed via X-Powered-By",
                location=url,
                evidence=f"X-Powered-By: {powered}",
                recommendation="Disable `poweredByHeader: false` (Next.js) or strip `X-Powered-By` at the edge.",
                confidence=0.95,
            )
        )

    return findings


async def _check_sourcemap(client: httpx.AsyncClient, js_url: str, js_body: str) -> Finding | None:
    candidates: list[str] = []
    m = SOURCEMAP_COMMENT_RE.search(js_body[-1000:])
    if m:
        ref = m.group(1).strip()
        if not ref.startswith("data:"):
            candidates.append(urljoin(js_url, ref))
    if not candidates and js_url.split("?")[0].endswith(".js"):
        candidates.append(js_url.split("?")[0] + ".map")

    for map_url in candidates[:1]:
        try:
            resp = await client.get(map_url, timeout=3.5)
            if resp.status_code != 200:
                continue
            ctype = resp.headers.get("content-type", "").lower()
            if "text/html" in ctype:
                continue
            snippet = resp.text[:4000]
            if '"mappings"' in snippet and '"sources"' in snippet:
                sources_count = 0
                try:
                    parsed = json.loads(resp.text)
                    sources_count = len(parsed.get("sources", []))
                except Exception:
                    pass
                h_id = hashlib.sha256(map_url.encode()).hexdigest()[:10]
                return Finding(
                    id=f"smap-{h_id}",
                    category="sourcemap",
                    severity=Severity.HIGH,
                    title="Public JavaScript SourceMap (.js.map) Exposed",
                    location=map_url,
                    evidence=f"Valid SourceMap publicly downloadable ({sources_count or 'multiple'} original source files exposed).",
                    recommendation=(
                        "Disable public production sourcemaps (`productionBrowserSourceMaps: false` in Next.js or "
                        "`build.sourcemap: false` / `'hidden'` in Vite) so attackers cannot reconstruct your full client source."
                    ),
                    confidence=0.98,
                )
        except Exception:
            continue
    return None


async def _check_accidental_exposures(client: httpx.AsyncClient, base_origin: str) -> list[Finding]:
    """Read-only checks for classic vibe-coding accidental exposures with strict content validation."""
    findings: list[Finding] = []
    probes = [
        ("/.env", "env"),
        ("/.git/HEAD", "git"),
        ("/openapi.json", "openapi"),
        ("/swagger.json", "openapi"),
    ]

    async def probe_one(path: str, kind: str) -> Finding | None:
        target = base_origin + path
        try:
            resp = await client.get(target, timeout=3.0)
            if resp.status_code != 200:
                return None
            ctype = resp.headers.get("content-type", "").lower()
            body = resp.text[:5000]
            if "<html" in body.lower() or "<!doctype html" in body.lower():
                return None

            if kind == "env":
                matches = ENV_LINE_RE.findall(body)
                if len(matches) >= 2:
                    keys_only = [line.split("=", 1)[0] for line in matches[:6]]
                    return Finding(
                        id="exp-dotenv-public",
                        category="exposure",
                        severity=Severity.CRITICAL,
                        title="Publicly Accessible .env File Detected",
                        location=target,
                        evidence=f"Exposed env variable keys (values redacted): {', '.join(keys_only)}",
                        recommendation="Block dotfiles at your web server/CDN immediately, delete .env from public/, and rotate EVERY key listed in that file.",
                        confidence=0.99,
                    )
            elif kind == "git":
                if body.strip().startswith("ref: refs/"):
                    return Finding(
                        id="exp-git-head-public",
                        category="exposure",
                        severity=Severity.CRITICAL,
                        title="Public .git Repository Metadata Exposed",
                        location=target,
                        evidence=f"/.git/HEAD returned: {body.strip()[:80]}",
                        recommendation="Block access to `/.git` in Nginx/Caddy/CDN immediately; attackers can reconstruct your entire source history.",
                        confidence=0.99,
                    )
            elif kind == "openapi":
                if ("json" in ctype or body.lstrip().startswith("{")) and ('"openapi"' in body or '"swagger"' in body):
                    return Finding(
                        id=f"exp-api-docs-{path.strip('/').replace('.', '-')}",
                        category="exposure",
                        severity=Severity.LOW,
                        title="Public OpenAPI / Swagger Spec Exposed in Production",
                        location=target,
                        evidence="Full API schema is publicly discoverable without authentication.",
                        recommendation="Disable `docs_url`/`openapi_url` in production if your API is private, or confirm every listed endpoint enforces authentication.",
                        confidence=0.92,
                    )
        except Exception:
            return None
        return None

    results = await asyncio.gather(*(probe_one(p, k) for p, k in probes))
    for item in results:
        if item:
            findings.append(item)
    return findings


async def scan_live_url(raw_url: str, timeout_budget: float = 9.0) -> UrlScanResult:
    normalized = validate_public_url(raw_url)
    parsed = urlparse(normalized)
    base_origin = f"{parsed.scheme}://{parsed.netloc}"

    result = UrlScanResult(normalized_url=normalized)
    headers = {"User-Agent": USER_AGENT, "Accept": "text/html,application/javascript,*/*;q=0.8"}

    async with httpx.AsyncClient(headers=headers, follow_redirects=True, timeout=6.0) as client:
        resp = await client.get(normalized)
        result.metadata["http_status"] = resp.status_code
        result.metadata["final_url"] = str(resp.url)
        result.checked_surfaces.append(f"Live HTML ({resp.status_code})")

        # 1. Security Headers
        result.findings.extend(_check_security_headers(str(resp.url), resp.headers))
        result.checked_surfaces.append("HTTP Security Headers & CORS")

        html = resp.text[:400_000]
        # 2. Scan HTML & inline scripts for secrets
        result.findings.extend(scan_text_for_secrets(html, str(resp.url)))

        soup = BeautifulSoup(html, "html.parser")
        script_urls: list[str] = []
        seen_scripts: set[str] = set()
        for tag in soup.find_all("script", src=True):
            src = tag["src"].strip()
            full = urljoin(str(resp.url), src)
            if urlparse(full).netloc == urlparse(str(resp.url)).netloc and full not in seen_scripts:
                seen_scripts.add(full)
                script_urls.append(full)
        script_urls = script_urls[:6]  # Fast budget: top 6 first-party JS bundles

        supabase_refs: set[str] = set(SUPABASE_URL_RE.findall(html))

        async def inspect_bundle(js_url: str) -> list[Finding]:
            bundle_findings: list[Finding] = []
            try:
                r = await client.get(js_url, timeout=4.0)
                if r.status_code != 200:
                    return []
                body = r.text[:500_000]
                supabase_refs.update(SUPABASE_URL_RE.findall(body))
                bundle_findings.extend(scan_text_for_secrets(body, js_url))
                smap = await _check_sourcemap(client, js_url, body)
                if smap:
                    bundle_findings.append(smap)
            except Exception:
                return []
            return bundle_findings

        bundle_task = asyncio.gather(*(inspect_bundle(u) for u in script_urls))
        exposure_task = _check_accidental_exposures(client, base_origin)

        try:
            bundle_results, exposure_results = await asyncio.wait_for(
                asyncio.gather(bundle_task, exposure_task), timeout=timeout_budget
            )
            for bl in bundle_results:
                result.findings.extend(bl)
            result.findings.extend(exposure_results)
        except asyncio.TimeoutError:
            result.metadata["partial_timeout"] = True

        result.checked_surfaces.append(f"First-Party JS Bundles & SourceMaps ({len(script_urls)} checked)")
        result.checked_surfaces.append("Accidental Exposure Paths (.env / .git / OpenAPI)")

        if supabase_refs:
            result.checked_surfaces.append("Supabase Client Footprint")
            has_sr = any(f.category == "supabase" for f in result.findings)
            if not has_sr:
                result.findings.append(
                    Finding(
                        id="info-supabase-rls-check",
                        category="supabase",
                        severity=Severity.INFO,
                        title="Supabase Endpoint Detected in Client Bundle — Verify RLS Policies",
                        location=next(iter(supabase_refs)),
                        evidence=f"Found public Supabase project reference ({next(iter(supabase_refs))}). No service_role key leaked.",
                        recommendation=(
                            "Exposing the Supabase URL + anon key is normal, but confirm Row Level Security (RLS) is ENABLED "
                            "on every table in `public` schema (`ALTER TABLE ... ENABLE ROW LEVEL SECURITY;`)."
                        ),
                        confidence=0.9,
                    )
                )

    result.findings = deduplicate_findings(result.findings)
    return result

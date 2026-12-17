from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, Response
from fastapi.staticfiles import StaticFiles

from app.badge import render_readme_badge_svg, render_share_card_png
from app.config import BASE_DIR, settings
from app.database import db
from app.models import ScanReport, ScanRequest
from app.orchestrator import build_demo_fixed_report, build_demo_mcp_report, build_demo_report, run_scan
from app.scanners.repo_scanner import parse_github_target

WEB_INDEX_PATH = BASE_DIR / "web" / "index.html"
WEB_ASSETS_DIR = BASE_DIR / "web" / "assets"
WEB_ASSETS_DIR.mkdir(parents=True, exist_ok=True)

app = FastAPI(
    title="SlopShield API",
    version=settings.app_version,
    description="30-second security & slopsquatting scanner for vibe-coded apps.",
    # Production hardening: do not publish the API schema / interactive docs.
    openapi_url=None,
    docs_url=None,
    redoc_url=None,
)

# Non-breaking CSP: locks down framing (allowlists Merry Shipmas embeds), plugins,
# <base> hijacking and form targets without restricting existing scripts/styles.
CSP_POLICY = (
    "frame-ancestors 'self' https://merryshipmas.com https://*.merryshipmas.com; "
    "object-src 'none'; base-uri 'self'; form-action 'self'"
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    response.headers.setdefault("Content-Security-Policy", CSP_POLICY)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    return response

app.mount("/assets", StaticFiles(directory=str(WEB_ASSETS_DIR)), name="assets")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["*"],
)


def _client_hash(request: Request) -> str:
    fwd = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
    ip = fwd or (request.client.host if request.client else "unknown")
    return hashlib.sha256(f"slopshield-rl:{ip}".encode()).hexdigest()[:24]


def _js_str(value: str) -> str:
    """Safely embed a value inside a double-quoted JS string in an inline <script>."""
    return json.dumps(value)[1:-1].replace("</", "<\\/")


def _safe_rescan_target(raw: str | None) -> str:
    """Only accept GitHub repos or public http(s) URLs as an auto-rescan target."""
    t = (raw or "").strip()[:300]
    if not t:
        return ""
    if parse_github_target(t):
        return t
    if t.startswith(("https://", "http://")) and " " not in t:
        return t
    return ""


def _render_index_html(
    report: ScanReport | None = None, rescan_target: str = "", report_expired: bool = False
) -> str:
    html = WEB_INDEX_PATH.read_text(encoding="utf-8")
    ms_pid = escape(settings.ms_project_id or "slopshield")
    html = html.replace("__MS_PROJECT_ID__", ms_pid)
    html = html.replace("__RESCAN_TARGET__", _js_str(rescan_target))
    html = html.replace("__REPORT_EXPIRED__", "1" if report_expired else "")

    if report is not None:
        title = escape(f"SlopShield: {report.score}/100 ({report.grade}) — {report.normalized_target}")
        desc = escape(report.roast_summary[:200])
        og_img = escape(f"{settings.public_base_url}/api/card/{report.scan_id}.png")
        og_tags = (
            f'<meta property="og:title" content="{title}" />\n'
            f'  <meta property="og:description" content="{desc}" />\n'
            f'  <meta property="og:image" content="{og_img}" />\n'
            f'  <meta name="twitter:card" content="summary_large_image" />\n'
            f'  <meta name="twitter:title" content="{title}" />\n'
            f'  <meta name="twitter:image" content="{og_img}" />'
        )
        html = html.replace("<!-- __OG_META__ -->", og_tags)
        html = html.replace("__INITIAL_SCAN_ID__", escape(report.scan_id))
    else:
        default_og = (
            '<meta property="og:title" content="SlopShield — 30s Security & Slopsquatting Scanner for Vibe-Coded Apps" />\n'
            '  <meta property="og:description" content="Catch leaked API keys, exposed SourceMaps, and AI-hallucinated npm/PyPI packages before launch." />'
        )
        html = html.replace("<!-- __OG_META__ -->", default_og)
        html = html.replace("__INITIAL_SCAN_ID__", "")
    return html


@app.get("/", response_class=HTMLResponse)
async def home() -> HTMLResponse:
    return HTMLResponse(content=_render_index_html(None), status_code=200)


def _get_or_build_report(scan_id: str) -> ScanReport | None:
    if scan_id == "demo-santa":
        return build_demo_report()
    if scan_id == "demo-santa-fixed":
        return build_demo_fixed_report()
    if scan_id == "demo-mcp":
        return build_demo_mcp_report()
    report = db.get_report(scan_id)
    if report is not None and report.metadata.get("ai_status") == "pending":
        # A restart can kill the background AI task; never leave a report "pending" forever.
        try:
            age = (datetime.now(timezone.utc) - datetime.fromisoformat(report.created_at)).total_seconds()
        except Exception:
            age = 0
        if age > settings.llm_background_timeout_seconds + 30:
            report.metadata["ai_status"] = "failed"
            db.save_report(report)
    return report


@app.get("/r/{scan_id}", response_class=HTMLResponse)
async def shared_report_page(scan_id: str, t: str | None = None) -> HTMLResponse:
    report = _get_or_build_report(scan_id)
    if not report:
        # Reports live on an ephemeral free-tier disk. If the link carries its target,
        # prefill the target so a visitor can choose to re-run the audit.
        rescan = _safe_rescan_target(t)
        return HTMLResponse(
            content=_render_index_html(None, rescan_target=rescan, report_expired=True),
            status_code=200 if rescan else 404,
        )
    return HTMLResponse(content=_render_index_html(report), status_code=200)


@app.get("/api/health")
async def health() -> dict:
    active_model = settings.gemini_model if settings.gemini_api_key else (settings.llm_model if settings.llm_api_key else "deterministic")
    return {
        "status": "ok",
        "app": settings.app_name,
        "version": settings.app_version,
        "ai_triage_enabled": bool(settings.gemini_api_key or settings.llm_api_key),
        "ai_model": active_model,
    }


@app.get("/api/stats")
async def stats() -> dict:
    return db.get_stats()


@app.get("/api/benchmark")
async def benchmark() -> dict:
    bench_path = BASE_DIR / "benchmark" / "results.json"
    if not bench_path.exists():
        return {"available": False, "message": "Benchmark results have not been generated yet."}
    try:
        data = json.loads(bench_path.read_text(encoding="utf-8"))
        data["available"] = True
        return data
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to load benchmark results: {exc}") from exc


@app.post("/api/scan", response_model=ScanReport)
async def create_scan(req: ScanRequest, request: Request) -> ScanReport:
    if req.target.strip().lower() not in ("demo", "demo-mcp", "sample", "demo://vibe-saas-demo.example", "demo://mcp-agent-toolkit"):
        allowed = db.check_and_record_rate_limit(_client_hash(request), settings.rate_limit_per_hour)
        if not allowed:
            raise HTTPException(
                status_code=429,
                detail="Rate limit exceeded for this IP (hourly safety cap). Please try again later.",
            )
    try:
        report = await run_scan(req)
        if report.cached:
            report.delete_token = None
        return report
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Scan failed cleanly: {exc}") from exc


@app.get("/api/report/{scan_id}", response_model=ScanReport)
async def get_report(scan_id: str) -> ScanReport:
    report = _get_or_build_report(scan_id)
    if not report:
        raise HTTPException(status_code=404, detail="Scan report not found.")
    # Never expose private delete_token on GET requests
    report.delete_token = None
    return report


@app.delete("/api/report/{scan_id}")
async def delete_report(scan_id: str, request: Request) -> dict:
    if scan_id in ("demo-santa", "demo-santa-fixed", "demo-mcp", "zospio", "8cwzdhem", "tnwmyrjy", "iw00glc4"):
        raise HTTPException(status_code=400, detail="Sample fixture report cannot be deleted.")
    report = db.get_report(scan_id)
    if not report:
        raise HTTPException(status_code=404, detail="Scan report not found.")
    token = (request.headers.get("x-delete-token") or request.query_params.get("token") or "").strip()
    if not report.delete_token or token != report.delete_token:
        raise HTTPException(status_code=403, detail="Invalid or missing delete token for this report.")
    db.delete_report(scan_id)
    return {"deleted": True, "scan_id": scan_id}


@app.get("/api/badge/{scan_id}.svg")
async def badge_svg(scan_id: str) -> Response:
    report = _get_or_build_report(scan_id)
    if not report:
        raise HTTPException(status_code=404, detail="Scan report not found.")
    svg = render_readme_badge_svg(report)
    return Response(content=svg, media_type="image/svg+xml", headers={"Cache-Control": "public, max-age=300"})


@app.get("/api/card/{scan_id}.png")
async def share_card_png(scan_id: str) -> Response:
    report = _get_or_build_report(scan_id)
    if not report:
        raise HTTPException(status_code=404, detail="Scan report not found.")
    png = render_share_card_png(report)
    return Response(content=png, media_type="image/png", headers={"Cache-Control": "public, max-age=300"})

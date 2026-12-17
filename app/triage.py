from __future__ import annotations

import asyncio
import difflib
import json
import re
from dataclasses import dataclass

import httpx

from app.config import settings
from app.models import Finding, PackageAudit, Severity

SYSTEM_INSTRUCTION = """You are SlopShield, a sharp, pragmatic application security engineer auditing vibe-coded apps.
You receive ONLY deterministic findings already discovered by our scanner (secrets are already redacted).
Your job:
1. Identify any obvious false positives from the findings list (return their exact IDs in `false_positive_ids` with a short reason).
2. Write a punchy, memorable 1-2 sentence geeky roast/verdict (`roast_summary`) calibrated to the score.
3. Write a concise, high-signal `fix_prompt_md` (Markdown) that the user can paste directly into any AI coding agent to fix the exact issues found.
4. Write a concise illustrative unified diff (`unified_patch`) showing concrete config/code fixes for the top issue(s).
Keep all fields compact (under 180 words total across the whole JSON) for fast turnaround.

Respond ONLY with valid JSON matching this schema:
{
  "false_positive_ids": [{"id": "string", "reason": "string"}],
  "roast_summary": "string",
  "fix_prompt_md": "string",
  "unified_patch": "string"
}
"""


@dataclass
class TriageOutput:
    roast_summary: str
    fix_prompt_md: str
    unified_patch: str
    false_positives: dict[str, str]
    engine: str


def _extract_json_block(text: str) -> dict | None:
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    try:
        return json.loads(cleaned)
    except Exception:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start != -1 and end > start:
            try:
                return json.loads(cleaned[start : end + 1])
            except Exception:
                return None
    return None


def _make_unified_diff(path: str, old_lines: list[str], new_lines: list[str]) -> str:
    """Build a strictly Git-valid unified diff using stdlib difflib (always ends with newline)."""
    diff_lines = list(
        difflib.unified_diff(
            old_lines,
            new_lines,
            fromfile=f"a/{path}",
            tofile=f"b/{path}",
            lineterm="",
        )
    )
    if not diff_lines:
        return ""
    return f"diff --git a/{path} b/{path}\n" + "\n".join(diff_lines) + "\n"


_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def _is_valid_unified_diff(patch_text: str) -> bool:
    """Verify unified diff hunk line counts match Git's parser rules."""
    if not patch_text or "@@" not in patch_text or "--- " not in patch_text or "+++ " not in patch_text:
        return False
    lines = patch_text.splitlines()
    i = 0
    saw_hunk = False
    while i < len(lines):
        m = _HUNK_RE.match(lines[i])
        if m:
            saw_hunk = True
            exp_old = int(m.group(2)) if m.group(2) is not None else 1
            exp_new = int(m.group(4)) if m.group(4) is not None else 1
            seen_old = 0
            seen_new = 0
            i += 1
            while i < len(lines):
                ln = lines[i]
                if ln.startswith(("diff --git ", "--- ", "+++ ", "@@ ")):
                    break
                if ln.startswith(" "):
                    seen_old += 1
                    seen_new += 1
                elif ln.startswith("-"):
                    seen_old += 1
                elif ln.startswith("+"):
                    seen_new += 1
                elif ln.startswith("\\ No newline"):
                    pass
                else:
                    return False
                i += 1
            if seen_old != exp_old or seen_new != exp_new:
                return False
            continue
        i += 1
    return saw_hunk


def _build_deterministic_fallback(
    target: str, score: int, findings: list[Finding], packages: list[PackageAudit]
) -> TriageOutput:
    crit = [f for f in findings if f.severity == Severity.CRITICAL]
    high = [f for f in findings if f.severity == Severity.HIGH]
    med = [f for f in findings if f.severity == Severity.MEDIUM]

    if not findings:
        roast = (
            "No exposed secrets, public SourceMaps, or suspicious packages were detected across the checked surfaces. "
            "Verify server-side auth and database RLS before launch."
        )
    elif crit:
        roast = (
            f"Found {len(crit)} critical exposure(s) that could compromise credentials, API spend, or database access. "
            f"Rotate affected keys and apply the FIX_PROMPT below before sharing this app publicly."
        )
    elif high:
        roast = (
            f"Detected {len(high)} high-severity issue(s) (score {score}/100). "
            f"Copy the FIX_PROMPT into your AI coding assistant, apply the fixes, and run a quick re-check."
        )
    else:
        roast = (
            f"Good baseline posture ({score}/100). Resolve the remaining {len(med) + len([f for f in findings if f.severity == Severity.LOW])} "
            f"hardening item(s) to reach Grade A+."
        )

    lines = [
        f"# SlopShield Auto-Fix Prompt for `{target}`",
        "",
        "Paste this directly into your **AI coding agent**:",
        "",
        "```markdown",
        f"You are auditing `{target}` based on deterministic findings from SlopShield.",
        "Fix every issue below cleanly without breaking existing functionality:",
        "",
    ]

    if not findings:
        lines.append("- No critical vulnerabilities detected. Double-check database RLS policies and rate limits before launch.")
    else:
        for idx, f in enumerate(findings[:10], start=1):
            lines.append(f"{idx}. [{f.severity.value.upper()}] {f.title} (`{f.location}`)")
            lines.append(f"   - Evidence: {f.evidence}")
            lines.append(f"   - Required fix: {f.recommendation}")

    bad_pkgs = [p for p in packages if p.status in ("hallucinated", "typosquat", "suspicious_new")]
    if bad_pkgs:
        lines.append("")
        lines.append("Supply-chain dependencies to verify immediately:")
        for p in bad_pkgs[:6]:
            hint = f" (did you mean `{p.similar_popular}`?)" if p.similar_popular else ""
            lines.append(f"- Remove/replace `{p.ecosystem}/{p.name}` — status: `{p.status}`{hint}")

    lines.extend(
        [
            "",
            "After applying fixes:",
            "- Confirm `.env*` is in `.gitignore` and zero secrets remain in client-side bundles.",
            "- Disable production browser sourcemaps and verify security headers (CSP, HSTS, nosniff).",
            "- Re-run SlopShield to confirm score >= 90.",
            "```",
        ]
    )

    patch_sections: list[str] = []
    has_hdr = any(f.category == "headers" for f in findings)
    has_smap = any(f.category == "sourcemap" for f in findings)
    has_env = any(f.category in ("secret", "exposure", "supabase") for f in findings)
    has_mcp = any("mcp" in f.location.lower() or "skill.md" in f.location.lower() for f in findings)
    has_compose = any("compose" in f.location.lower() for f in findings)

    if has_env:
        patch_sections.append(
            _make_unified_diff(
                ".gitignore",
                ["node_modules/", ".next/"],
                [
                    "node_modules/",
                    ".next/",
                    ".env",
                    ".env.local",
                    ".env.production",
                    "*.pem",
                    "*.key",
                ],
            )
        )
    if has_mcp:
        patch_sections.append(
            _make_unified_diff(
                "mcp_config.json",
                [
                    "{",
                    '  "headers": {',
                    '    "Authorization": "Bearer mcp_live_REDACTED"',
                    "  }",
                    "}",
                ],
                [
                    "{",
                    '  "headers": {',
                    '    "Authorization": "Bearer ${MCP_API_KEY}"',
                    "  }",
                    "}",
                ],
            )
        )
    if has_compose:
        patch_sections.append(
            _make_unified_diff(
                "docker-compose.yml",
                [
                    "services:",
                    "  app:",
                    "    image: app:latest",
                    "    privileged: true",
                ],
                [
                    "services:",
                    "  app:",
                    "    image: app:latest",
                    "    security_opt:",
                    "      - no-new-privileges:true",
                ],
            )
        )
    if has_smap or has_hdr:
        patch_sections.append(
            _make_unified_diff(
                "next.config.mjs",
                [
                    "const nextConfig = {",
                    "};",
                    "export default nextConfig;",
                ],
                [
                    "const nextConfig = {",
                    "  poweredByHeader: false,",
                    "  productionBrowserSourceMaps: false,",
                    "  async headers() {",
                    "    return [{",
                    "      source: '/(.*)',",
                    "      headers: [",
                    "        { key: 'X-Content-Type-Options', value: 'nosniff' },",
                    "        { key: 'X-Frame-Options', value: 'DENY' },",
                    "        { key: 'Strict-Transport-Security', value: 'max-age=63072000; includeSubDomains; preload' },",
                    "        { key: 'Content-Security-Policy', value: \"default-src 'self'\" },",
                    "      ],",
                    "    }];",
                    "  },",
                    "};",
                    "export default nextConfig;",
                ],
            )
        )

    unified_patch = (
        "\n".join(s.rstrip("\n") for s in patch_sections if s) + "\n"
        if patch_sections
        else "# No automated config diff needed — target passed baseline hardening checks.\n"
    )

    return TriageOutput(
        roast_summary=roast,
        fix_prompt_md="\n".join(lines),
        unified_patch=unified_patch,
        false_positives={},
        engine="deterministic",
    )


async def _call_gemini_interactions(prompt: str, timeout: float) -> str | None:
    """
    Call Gemini 4 via the current `google-genai` Interactions API (with `store=False` for privacy),
    falling back to the official Interactions REST endpoint if `google-genai` isn't installed yet.
    """
    api_key = settings.gemini_api_key
    if not api_key:
        return None

    # 1. Preferred: Official `google-genai` SDK (>= 3.8.0) Interactions API
    try:
        from google import genai  # type: ignore

        def _sync_call() -> str:
            client = genai.Client(api_key=api_key)
            interaction = client.interactions.create(
                model=settings.gemini_model,
                system_instruction=SYSTEM_INSTRUCTION,
                input=prompt,
                generation_config={"max_output_tokens": 1600},
                store=False,
            )
            return interaction.output_text or ""

        return await asyncio.wait_for(asyncio.to_thread(_sync_call), timeout=timeout)
    except ImportError:
        pass
    except Exception:
        return None

    # 2. Fallback: Official Gemini Interactions REST API
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.post(
                "https://generativelanguage.googleapis.com/v1beta/interactions",
                headers={
                    "x-goog-api-key": api_key,
                    "Content-Type": "application/json",
                    "Api-Revision": "2026-05-20",
                },
                json={
                    "model": settings.gemini_model,
                    "system_instruction": SYSTEM_INSTRUCTION,
                    "input": prompt,
                    "generation_config": {"max_output_tokens": 1600},
                    "store": False,
                },
            )
            if resp.status_code != 200:
                return None
            data = resp.json()
            if isinstance(data.get("output_text"), str):
                return data["output_text"]
            for step in reversed(data.get("steps", [])):
                if step.get("type") == "model_output":
                    texts = [
                        item.get("text", "")
                        for item in step.get("content", [])
                        if item.get("type") == "text"
                    ]
                    if texts:
                        return "".join(texts)
    except Exception:
        return None
    return None


async def _call_openai_compat(
    prompt: str, model_name: str | None = None, timeout: float | None = None
) -> str | None:
    """Optional free OpenAI-compatible triage (e.g. SiliconFlow DeepSeek-V3 / Qwen / Groq)."""
    if not settings.llm_api_key:
        return None
    chosen_model = (model_name or settings.llm_model).strip()
    if not chosen_model:
        return None
    url = f"{settings.llm_base_url}/chat/completions"
    headers = {
        "Authorization": f"Bearer {settings.llm_api_key}",
        "Content-Type": "application/json",
    }
    base_payload = {
        "model": chosen_model,
        "messages": [
            {"role": "system", "content": SYSTEM_INSTRUCTION},
            {"role": "user", "content": prompt},
        ],
        "temperature": 0.3,
        "max_tokens": 550,
    }
    try:
        async with httpx.AsyncClient(timeout=timeout or settings.llm_timeout_seconds) as client:
            resp = await client.post(
                url,
                headers=headers,
                json={**base_payload, "response_format": {"type": "json_object"}},
            )
            if resp.status_code == 400:
                resp = await client.post(url, headers=headers, json=base_payload)
            if resp.status_code != 200:
                return None
            return resp.json()["choices"][0]["message"]["content"]
    except Exception:
        return None


def ai_triage_enabled() -> bool:
    return bool(settings.gemini_api_key or settings.llm_api_key)


async def run_triage_and_fix_gen(
    target: str,
    score: int,
    findings: list[Finding],
    packages: list[PackageAudit],
    timeout: float | None = None,
) -> TriageOutput:
    fallback = _build_deterministic_fallback(target, score, findings, packages)
    if not settings.gemini_api_key and not settings.llm_api_key:
        return fallback

    compact_findings = [
        {
            "id": f.id,
            "category": f.category,
            "severity": f.severity.value,
            "title": f.title,
            "location": f.location,
            "evidence": f.evidence[:180],
        }
        for f in findings[:12]
    ]
    compact_pkgs = [
        {"ecosystem": p.ecosystem, "name": p.name, "status": p.status, "note": p.note}
        for p in packages
        if p.status != "safe"
    ][:8]

    prompt = json.dumps(
        {
            "target": target,
            "preliminary_score": score,
            "findings": compact_findings,
            "risky_packages": compact_pkgs,
        },
        ensure_ascii=False,
    )

    budget = timeout if timeout is not None else settings.llm_timeout_seconds

    async def candidate(name, call):
        try:
            raw = await call
        except Exception:
            return name, None
        parsed = _extract_json_block(raw) if raw else None
        if not isinstance(parsed, dict):
            return name, None
        summary = parsed.get("roast_summary")
        fix_prompt = parsed.get("fix_prompt_md")
        if not isinstance(summary, str) or not summary.strip():
            return name, None
        if not isinstance(fix_prompt, str) or not fix_prompt.strip():
            return name, None
        return name, parsed

    tasks: list[asyncio.Task] = []
    if settings.gemini_api_key:
        tasks.append(asyncio.create_task(candidate(
            settings.gemini_model, _call_gemini_interactions(prompt, budget),
        )))
    models = dict.fromkeys((settings.llm_model, settings.llm_fallback_model))
    if settings.llm_api_key:
        for name in filter(None, models):
            tasks.append(asyncio.create_task(candidate(name, _call_openai_compat(prompt, name, budget))))

    parsed = None
    engine_name = ""
    try:
        for completed in asyncio.as_completed(tasks, timeout=budget):
            name, result = await completed
            if result is not None:
                engine_name, parsed = name, result
                break
    except TimeoutError:
        pass
    finally:
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    if parsed is None:
        return fallback

    fp_map: dict[str, str] = {}
    for item in parsed.get("false_positive_ids", []) or []:
        if isinstance(item, dict) and item.get("id"):
            fp_map[str(item["id"])] = str(item.get("reason", "Triaged as likely placeholder/false positive."))

    raw_patch = str(parsed.get("unified_patch") or "").strip()
    if raw_patch and _is_valid_unified_diff(raw_patch):
        chosen_patch = raw_patch + "\n"
    else:
        chosen_patch = fallback.unified_patch

    return TriageOutput(
        roast_summary=str(parsed.get("roast_summary") or fallback.roast_summary),
        fix_prompt_md=str(parsed.get("fix_prompt_md") or fallback.fix_prompt_md),
        unified_patch=chosen_patch,
        false_positives=fp_map,
        engine=engine_name,
    )

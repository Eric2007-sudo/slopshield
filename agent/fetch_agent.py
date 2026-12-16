"""
SlopShield Fetch.ai ASI:One Autonomous Security Agent (uAgents + Chat Protocol).

Usage:
  1. pip install uagents uagents-core
  2. Set FETCH_AGENT_SEED, PUBLIC_BASE_URL, GEMINI_API_KEY, MS_PROJECT_ID, MS_FETCH_HMAC_SECRET in .env
  3. python -m agent.fetch_agent
  4. Register on Agentverse and paste your `agent1q...` address & ASI:One link into Merry Shipmas!

Example 1-line ASI:One prompt for judges:
  Audit https://github.com/vercel/next.js for leaked secrets and slopsquatting
"""

from __future__ import annotations

import asyncio
import os
import re
from datetime import datetime, timezone
from uuid import uuid4

from app.config import settings
from app.models import ScanReport, ScanRequest, Severity
from app.orchestrator import run_scan
from app.telemetry import ping_fetch_user

import httpx

URL_OR_REPO_RE = re.compile(
    r"(https?://[^\s<>\"']+|(?:github\.com/)?[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)"
)


def extract_target_from_prompt(text: str) -> str | None:
    cleaned = text.strip()
    low = cleaned.lower()
    if "demo-mcp" in low and "http" not in low:
        return "demo-mcp"
    if "demo" in low and "http" not in low:
        return "demo"
    m = URL_OR_REPO_RE.search(cleaned)
    if not m:
        return None
    candidate = m.group(1).rstrip(".,);!?")
    if candidate.startswith("github.com/"):
        candidate = "https://" + candidate
    return candidate


def format_agent_markdown(report) -> str:
    active = report.active_findings
    crit = sum(1 for f in active if f.severity == Severity.CRITICAL)
    high = sum(1 for f in active if f.severity == Severity.HIGH)
    med = sum(1 for f in active if f.severity == Severity.MEDIUM)

    sandbox_tag = "Luxor MicroVM" if report.sandbox.used_luxor else report.sandbox.mode
    lines = [
        f"## SlopShield Audit: `{report.normalized_target}`",
        f"**Score:** `{report.score}/100 ({report.grade})` — **{report.verdict_badge}**",
        f"**Findings:** {crit} Critical · {high} High · {med} Medium | **Latency:** {report.duration_ms}ms | **Sandbox:** `{sandbox_tag}` | **Triage:** `{report.triage_engine}`",
        "",
        f"> {report.roast_summary}",
        "",
    ]
    if active:
        lines.append("### Top Findings")
        for f in active[:5]:
            lines.append(f"- **[{f.severity.value.upper()}] {f.title}** (`{f.location}`) — {f.evidence}")
        lines.append("")
    else:
        lines.append("### Clean Pass\nNo exposed secrets, SourceMaps, or slopsquatting packages detected.\n")

    report_url = f"{settings.public_base_url}/r/{report.scan_id}"
    lines.append(f"### Full Interactive Report, `FIX_PROMPT.md` & Share Card\n{report_url}")
    return "\n".join(lines)


def build_fetch_agent():
    from uagents import Agent, Context, Protocol
    from uagents_core.contrib.protocols.chat import (
        ChatAcknowledgement,
        ChatMessage,
        TextContent,
        chat_protocol_spec,
    )

    agent = Agent(
        name="slopshield_agent",
        seed=os.getenv("FETCH_AGENT_SEED", "slopshield-v1-change-me"),
        port=int(os.getenv("FETCH_AGENT_PORT", "8001")),
        mailbox=True,
    )

    chat_proto = Protocol(spec=chat_protocol_spec)

    @chat_proto.on_message(ChatMessage)
    async def handle_chat(ctx: Context, sender: str, msg: ChatMessage):
        await ctx.send(
            sender,
            ChatAcknowledgement(timestamp=datetime.now(timezone.utc), acknowledged_msg_id=msg.msg_id),
        )

        text_parts = [item.text for item in msg.content if isinstance(item, TextContent)]
        user_text = " ".join(text_parts).strip()
        if not user_text:
            return

        # Fire anonymous HMAC-SHA256 Merry Shipmas telemetry counter (`channel: fetch`)
        # only on non-empty user text turns (per official shipmas-starter spec).
        asyncio.create_task(ping_fetch_user(sender))
        target = extract_target_from_prompt(user_text)

        if not target:
            reply_text = (
                "**SlopShield** — Send me any **public website URL** or **public GitHub repo** (e.g. "
                "`Audit https://github.com/owner/repo`, `Audit https://myapp.vercel.app`, `demo`, or `demo-mcp`) "
                "and I'll audit secrets, SourceMaps, slopsquatting, and MCP/Extension/Docker risks in under 15 seconds!"
            )
        else:
            sla_seconds = float(os.getenv("AGENT_SLA_SECONDS", "15"))
            try:
                api_url = os.getenv("SLOPSHIELD_API_URL", "").strip().rstrip("/")

                async def _execute_audit():
                    if api_url:
                        try:
                            async with httpx.AsyncClient(timeout=sla_seconds) as client:
                                resp = await client.post(
                                    f"{api_url}/api/scan",
                                    json={"target": target, "authorized": True, "use_luxor": False},
                                )
                                if resp.status_code == 200:
                                    return ScanReport.model_validate(resp.json())
                        except Exception:
                            pass
                    return await run_scan(ScanRequest(target=target, authorized=True, use_luxor=False))

                report = await asyncio.wait_for(_execute_audit(), timeout=sla_seconds)
                reply_text = format_agent_markdown(report)
            except asyncio.TimeoutError:
                reply_text = (
                    f"**SlopShield** hit the {int(sla_seconds)}s live audit guard for `{target}`. "
                    f"Try the interactive web scanner directly at {settings.public_base_url} or run `demo` / `demo-mcp`."
                )
            except Exception as exc:
                reply_text = f"SlopShield could not audit `{target}`: {exc}"

        await ctx.send(
            sender,
            ChatMessage(
                timestamp=datetime.now(timezone.utc),
                msg_id=uuid4(),
                content=[TextContent(type="text", text=reply_text)],
            ),
        )

    @chat_proto.on_message(ChatAcknowledgement)
    async def handle_ack(ctx: Context, sender: str, msg: ChatAcknowledgement):
        ctx.logger.debug(f"Ack from {sender} for {msg.acknowledged_msg_id}")

    agent.include(chat_proto, publish_manifest=True)
    return agent


if __name__ == "__main__":
    agent = build_fetch_agent()
    print(f"SlopShield Fetch.ai Agent address: {agent.address}")
    agent.run()

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
from dataclasses import dataclass
from typing import Iterable

from app.models import Finding, Severity


@dataclass(frozen=True)
class SecretRule:
    rule_id: str
    title: str
    pattern: re.Pattern[str]
    severity: Severity
    recommendation: str
    min_entropy: float = 3.0


PLACEHOLDER_MARKERS = (
    "example",
    "placeholder",
    "your_key",
    "your-api-key",
    "your_api_key",
    "changeme",
    "replace_me",
    "replace-me",
    "dummy",
    "fake",
    "sample",
    "xxxxxx",
    "000000",
    "123456",
    "test_key",
    "sk-test",
    "pk_test",
    "sk_test",
    "demo_key",
)


SECRET_RULES: tuple[SecretRule, ...] = (
    SecretRule(
        rule_id="openai_key",
        title="Exposed OpenAI API Key",
        pattern=re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{24,120}\b"),
        severity=Severity.CRITICAL,
        recommendation="Revoke the key immediately in OpenAI Dashboard, move calls to a server-side route, and load OPENAI_API_KEY only from server environment variables.",
        min_entropy=3.4,
    ),
    SecretRule(
        rule_id="anthropic_key",
        title="Exposed Anthropic API Key",
        pattern=re.compile(r"\bsk-ant-api03-[A-Za-z0-9_-]{32,120}\b"),
        severity=Severity.CRITICAL,
        recommendation="Rotate the key in Anthropic Console and proxy all model calls through a backend endpoint.",
        min_entropy=3.4,
    ),
    SecretRule(
        rule_id="google_api_key",
        title="Exposed Google / Gemini API Key",
        pattern=re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
        severity=Severity.HIGH,
        recommendation="If this is a Gemini/Maps key without strict HTTP referrer restrictions, rotate it in Google AI Studio / Cloud Console and call Gemini from server-side code only.",
        min_entropy=3.3,
    ),
    SecretRule(
        rule_id="stripe_live_secret",
        title="Exposed Stripe Live Secret Key",
        pattern=re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,99}\b"),
        severity=Severity.CRITICAL,
        recommendation="Roll the Stripe live secret key immediately in Stripe Dashboard and never embed sk_live_ or rk_live_ keys in client bundles or repositories.",
        min_entropy=3.3,
    ),
    SecretRule(
        rule_id="aws_access_key",
        title="Exposed AWS Access Key ID",
        pattern=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        severity=Severity.CRITICAL,
        recommendation="Deactivate this IAM access key in AWS IAM Console immediately and migrate to short-lived IAM roles.",
        min_entropy=3.0,
    ),
    SecretRule(
        rule_id="github_pat",
        title="Exposed GitHub Personal Access Token",
        pattern=re.compile(r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,100}|gho_[A-Za-z0-9]{36})\b"),
        severity=Severity.CRITICAL,
        recommendation="Revoke the token in GitHub Settings -> Developer Settings -> Personal Access Tokens immediately.",
        min_entropy=3.3,
    ),
    SecretRule(
        rule_id="slack_token",
        title="Exposed Slack API Token",
        pattern=re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{20,80}\b"),
        severity=Severity.CRITICAL,
        recommendation="Revoke the Slack token immediately and store tokens exclusively in server secrets.",
        min_entropy=3.2,
    ),
    SecretRule(
        rule_id="huggingface_token",
        title="Exposed Hugging Face Token",
        pattern=re.compile(r"\bhf_[A-Za-z0-9]{24,60}\b"),
        severity=Severity.HIGH,
        recommendation="Revoke the Hugging Face token and move inference calls to server-side environment variables.",
        min_entropy=3.2,
    ),
    SecretRule(
        rule_id="groq_key",
        title="Exposed Groq API Key",
        pattern=re.compile(r"\bgsk_[A-Za-z0-9]{32,80}\b"),
        severity=Severity.CRITICAL,
        recommendation="Rotate the Groq API key immediately and never ship LLM credentials to the browser.",
        min_entropy=3.3,
    ),
    SecretRule(
        rule_id="resend_key",
        title="Exposed Resend Email API Key",
        pattern=re.compile(r"\bre_[A-Za-z0-9_]{24,60}\b"),
        severity=Severity.HIGH,
        recommendation="Revoke the Resend API key so attackers cannot send phishing emails from your domain.",
        min_entropy=3.3,
    ),
    SecretRule(
        rule_id="sendgrid_key",
        title="Exposed SendGrid API Key",
        pattern=re.compile(r"\bSG\.[A-Za-z0-9_-]{16,32}\.[A-Za-z0-9_-]{32,64}\b"),
        severity=Severity.CRITICAL,
        recommendation="Delete this SendGrid key immediately and restrict email sending to authenticated backend routes.",
        min_entropy=3.4,
    ),
    SecretRule(
        rule_id="private_key_block",
        title="Exposed Private Cryptographic Key",
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
        severity=Severity.CRITICAL,
        recommendation="Remove the private key from code/public assets immediately and regenerate the keypair.",
        min_entropy=2.5,
    ),
    SecretRule(
        rule_id="database_uri_password",
        title="Database Connection String With Embedded Password",
        pattern=re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^/\s:@\"']+:[^/\s@\"']{4,}@[^\s\"'<>]+"
        ),
        severity=Severity.CRITICAL,
        recommendation="Rotate the database password immediately and inject DATABASE_URL only through server-side secrets.",
        min_entropy=3.0,
    ),
    SecretRule(
        rule_id="discord_webhook",
        title="Exposed Discord Webhook URL",
        pattern=re.compile(r"https://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/\d{16,22}/[A-Za-z0-9_-]{40,80}"),
        severity=Severity.MEDIUM,
        recommendation="Delete and regenerate the Discord webhook, and trigger notifications only from backend code.",
        min_entropy=3.2,
    ),
    SecretRule(
        rule_id="generic_secret_assignment",
        title="Hardcoded High-Entropy Secret Assignment",
        pattern=re.compile(
            r"""(?i)\b(?:jwt_secret|secret_key|private_key|supabase_service_role_key|service_role_key|api_secret|client_secret|auth_secret)\b\s*[:=]\s*["']([A-Za-z0-9_\-./+=]{20,120})["']"""
        ),
        severity=Severity.HIGH,
        recommendation="Move hardcoded secrets out of source code and into `.env` (gitignored) or your host's secret manager.",
        min_entropy=3.6,
    ),
)

JWT_PATTERN = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\b")


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    freq: dict[str, int] = {}
    for ch in value:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def is_likely_placeholder(value: str, context: str = "") -> bool:
    low = value.lower()
    ctx_low = context.lower()
    if any(marker in low for marker in PLACEHOLDER_MARKERS):
        return True
    if len(set(low)) <= 5:
        return True
    if any(p in ctx_low for p in ("your_api_key", "example_key", "replace with your", "dummy_secret")):
        return True
    return False


def mask_secret(value: str) -> str:
    clean = value.strip()
    if len(clean) <= 10:
        return clean[:2] + "••••" + clean[-2:]
    return f"{clean[:6]}••••{clean[-4:]}"


def _decode_jwt_payload(token: str) -> dict | None:
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        payload_b64 = parts[1] + "=" * (-len(parts[1]) % 4)
        raw = base64.urlsafe_b64decode(payload_b64.encode("ascii"))
        return json.loads(raw.decode("utf-8", errors="ignore"))
    except Exception:
        return None


def _line_and_snippet(text: str, start: int, end: int) -> tuple[int, str]:
    line_num = text.count("\n", 0, start) + 1
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    if line_end == -1:
        line_end = len(text)
    raw_line = text[line_start:line_end]
    # Trim very long minified JS lines around the match
    if len(raw_line) > 160:
        rel_start = max(0, start - line_start - 40)
        rel_end = min(len(raw_line), end - line_start + 40)
        raw_line = "..." + raw_line[rel_start:rel_end] + "..."
    return line_num, raw_line.strip()


def scan_text_for_secrets(text: str, source_label: str) -> list[Finding]:
    """Deterministically scan text for leaked secrets & Supabase service_role JWTs."""
    findings: list[Finding] = []
    seen_hashes: set[str] = set()

    # 1. Inspect JWTs explicitly to distinguish lethal Supabase service_role vs harmless anon keys
    for m in JWT_PATTERN.finditer(text):
        token = m.group(0)
        payload = _decode_jwt_payload(token)
        if not isinstance(payload, dict):
            continue
        role = str(payload.get("role", "")).lower()
        iss = str(payload.get("iss", "")).lower()
        if role == "service_role" or (role == "admin" and "supabase" in iss):
            dedup = hashlib.sha256(f"jwt:{source_label}:{token[:18]}".encode()).hexdigest()[:12]
            if dedup in seen_hashes:
                continue
            seen_hashes.add(dedup)
            line_num, _ = _line_and_snippet(text, m.start(), m.end())
            findings.append(
                Finding(
                    id=f"sec-supabase-sr-{dedup}",
                    category="supabase",
                    severity=Severity.CRITICAL,
                    title="Supabase service_role JWT Exposed (Bypasses All RLS!)",
                    location=f"{source_label}:L{line_num}",
                    evidence=f"Decoded JWT role='service_role' ({mask_secret(token)})",
                    recommendation=(
                        "Rotate your Supabase service_role key immediately in Supabase Project Settings -> API. "
                        "A service_role key bypasses all Row Level Security policies and must NEVER exist in client code or Git."
                    ),
                    confidence=0.99,
                )
            )

    # 2. High-confidence secret rules + Shannon entropy filter
    for rule in SECRET_RULES:
        for m in rule.pattern.finditer(text):
            matched = m.group(1) if m.lastindex else m.group(0)
            line_num, snippet = _line_and_snippet(text, m.start(), m.end())
            if is_likely_placeholder(matched, snippet):
                continue
            if shannon_entropy(matched) < rule.min_entropy:
                continue
            dedup = hashlib.sha256(f"{rule.rule_id}:{source_label}:{matched[:16]}".encode()).hexdigest()[:12]
            if dedup in seen_hashes:
                continue
            seen_hashes.add(dedup)

            masked = mask_secret(matched)
            safe_snippet = snippet.replace(matched, masked)
            findings.append(
                Finding(
                    id=f"sec-{rule.rule_id}-{dedup}",
                    category="secret",
                    severity=rule.severity,
                    title=rule.title,
                    location=f"{source_label}:L{line_num}",
                    evidence=f"Masked match: {masked} | Context: {safe_snippet[:140]}",
                    recommendation=rule.recommendation,
                    confidence=0.94,
                )
            )

    return findings


def deduplicate_findings(findings: Iterable[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, str]] = set()
    unique: list[Finding] = []
    for f in findings:
        key = (f.category, f.title, f.location.split(":L")[0])
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique

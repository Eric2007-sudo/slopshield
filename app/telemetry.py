from __future__ import annotations

import hashlib
import hmac
import logging
import os

import httpx

from app.config import settings

_LOGGER = logging.getLogger("shipmas.telemetry")


def hash_person_id(
    raw_sender_id: str,
    secret: str | None = None,
    project_id: str | None = None,
) -> str:
    """
    Official Merry Shipmas x Fetch.ai HMAC-SHA256 privacy hash (`u_<24 hex>`).
    Matches `nerdconf/shipmas-starter/fetch-agent/fetch_users_ping.py`:
      HMAC-SHA256(key=MS_INGEST_KEY, msg=f"{MS_PROJECT_ID}:fetch:{sender}")
    """
    key = (secret or settings.ms_ingest_key or "slopshield-local-dev-salt").encode("utf-8")
    pid = (project_id or settings.ms_project_id or "slopshield").strip()
    msg = f"{pid}:fetch:{raw_sender_id.strip()}".encode("utf-8")
    digest = hmac.new(key, msg, hashlib.sha256).hexdigest()[:24]
    return f"u_{digest}"


async def ping_fetch_user(raw_sender_id: str) -> bool:
    """
    Report an anonymous Fetch.ai ASI:One user turn to Merry Shipmas telemetry
    (`POST /api/v1/public/users` with `X-MS-Ingest-Key`, `channel: fetch`, `hashed_person_id`).
    Non-blocking & fail-safe: never interrupts the agent reply.
    """
    project_id = (os.getenv("MS_PROJECT_ID") or settings.ms_project_id).strip()
    ingest_key = (os.getenv("MS_INGEST_KEY") or os.getenv("MS_FETCH_HMAC_SECRET") or settings.ms_ingest_key).strip()
    endpoint = (os.getenv("MS_USERS_ENDPOINT") or settings.ms_telemetry_endpoint).strip()
    debug = os.getenv("MS_TELEMETRY_DEBUG", "").strip().lower() in ("1", "true", "yes")
    sender = raw_sender_id.strip()

    if not (project_id and ingest_key and endpoint and sender):
        return False

    payload = {
        "project_id": project_id,
        "channel": "fetch",
        "hashed_person_id": hash_person_id(sender, secret=ingest_key, project_id=project_id),
    }
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            resp = await client.post(
                endpoint,
                json=payload,
                headers={
                    "Content-Type": "application/json",
                    "X-MS-Ingest-Key": ingest_key,
                },
            )
            if debug:
                _LOGGER.info("Shipmas telemetry ping HTTP %s", resp.status_code)
            return resp.status_code < 400
    except Exception as exc:
        if debug:
            _LOGGER.warning("Shipmas telemetry ping failed: %s", type(exc).__name__)
        return False

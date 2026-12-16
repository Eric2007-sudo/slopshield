from __future__ import annotations

import json
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, Optional

from app.config import settings
from app.models import ScanReport


class Database:
    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = db_path or settings.db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._conn() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY,
                    normalized_target TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    score INTEGER NOT NULL,
                    created_ts REAL NOT NULL,
                    report_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_scans_target_ts
                    ON scans (normalized_target, created_ts DESC);

                CREATE TABLE IF NOT EXISTS registry_cache (
                    cache_key TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL,
                    expires_ts REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS rate_limits (
                    client_hash TEXT NOT NULL,
                    hit_ts REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_rate_limits_client_ts
                    ON rate_limits (client_hash, hit_ts DESC);
                """
            )
            self._seed_curated_samples(conn)

    def _seed_curated_samples(self, conn: sqlite3.Connection) -> None:
        seed_path = Path(__file__).resolve().parent / "seed_samples.json"
        if not seed_path.exists():
            return
        try:
            items = json.loads(seed_path.read_text(encoding="utf-8"))
        except Exception:
            return
        for item in items:
            sid = item.get("scan_id")
            if not sid:
                continue
            exists = conn.execute("SELECT 1 FROM scans WHERE scan_id = ?", (sid,)).fetchone()
            if not exists:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO scans (scan_id, normalized_target, mode, score, created_ts, report_json)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        sid,
                        item.get("normalized_target", ""),
                        item.get("mode", "github"),
                        int(item.get("score", 0)),
                        time.time() - 3600,
                        json.dumps(item),
                    ),
                )

    def save_report(self, report: ScanReport) -> None:
        with self._conn() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO scans (scan_id, normalized_target, mode, score, created_ts, report_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    report.scan_id,
                    report.normalized_target,
                    report.mode.value,
                    report.score,
                    time.time(),
                    report.model_dump_json(),
                ),
            )

    def get_report(self, scan_id: str) -> Optional[ScanReport]:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT report_json FROM scans WHERE scan_id = ?", (scan_id,)
            ).fetchone()
            if not row:
                return None
            return ScanReport.model_validate_json(row["report_json"])

    def delete_report(self, scan_id: str) -> bool:
        with self._conn() as conn:
            cur = conn.execute("DELETE FROM scans WHERE scan_id = ?", (scan_id,))
            return cur.rowcount > 0

    def get_recent_cached_report(self, normalized_target: str, ttl_seconds: int) -> Optional[ScanReport]:
        cutoff = time.time() - ttl_seconds
        with self._conn() as conn:
            row = conn.execute(
                """
                SELECT report_json FROM scans
                WHERE normalized_target = ? AND created_ts >= ?
                ORDER BY created_ts DESC LIMIT 1
                """,
                (normalized_target, cutoff),
            ).fetchone()
            if not row:
                return None
            report = ScanReport.model_validate_json(row["report_json"])
            report.cached = True
            return report

    def get_registry_cache(self, cache_key: str) -> Optional[dict[str, Any]]:
        now = time.time()
        with self._conn() as conn:
            row = conn.execute(
                "SELECT payload_json FROM registry_cache WHERE cache_key = ? AND expires_ts > ?",
                (cache_key, now),
            ).fetchone()
            if not row:
                return None
            return json.loads(row["payload_json"])

    def set_registry_cache(self, cache_key: str, payload: dict[str, Any], ttl_seconds: int) -> None:
        with self._conn() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO registry_cache (cache_key, payload_json, expires_ts)
                VALUES (?, ?, ?)
                """,
                (cache_key, json.dumps(payload), time.time() + ttl_seconds),
            )

    def check_and_record_rate_limit(self, client_hash: str, limit_per_hour: int) -> bool:
        now = time.time()
        window_start = now - 3600
        with self._conn() as conn:
            conn.execute("DELETE FROM rate_limits WHERE hit_ts < ?", (window_start,))
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM rate_limits WHERE client_hash = ?",
                (client_hash,),
            ).fetchone()
            if row and row["cnt"] >= limit_per_hour:
                return False
            conn.execute(
                "INSERT INTO rate_limits (client_hash, hit_ts) VALUES (?, ?)",
                (client_hash, now),
            )
            return True

    def get_stats(self) -> dict[str, Any]:
        """Return strictly anonymous aggregate counts + curated public benchmarks (never exposes users' scans)."""
        curated_real_order = [
            ("zospio", "refined-github/refined-github (CI · 68/B)"),
            ("8cwzdhem", "darkreader/darkreader (Extension · 82/A-)"),
            ("tnwmyrjy", "jlowin/fastmcp (MCP · 100/A+)"),
            ("iw00glc4", "modelcontextprotocol/servers (MCP · 100/A+)"),
        ]
        with self._conn() as conn:
            total = conn.execute("SELECT COUNT(*) AS c FROM scans WHERE mode != 'demo'").fetchone()["c"]
            avg_row = conn.execute("SELECT AVG(score) AS a FROM scans WHERE mode != 'demo'").fetchone()
            real_samples: list[dict[str, Any]] = []
            for sid, fallback_label in curated_real_order:
                row = conn.execute(
                    "SELECT scan_id, score FROM scans WHERE scan_id = ?",
                    (sid,),
                ).fetchone()
                if row:
                    real_samples.append(
                        {
                            "scan_id": row["scan_id"],
                            "label": fallback_label,
                            "mode": "real_sample",
                            "score": row["score"],
                        }
                    )
            return {
                "total_scans": total,
                "average_score": round(avg_row["a"], 1) if avg_row and avg_row["a"] is not None else None,
                "real_samples": real_samples,
                "samples": [
                    {
                        "scan_id": "demo-santa",
                        "label": "Synthetic Web App (Before Fix · 0)",
                        "mode": "sample",
                        "score": 0,
                    },
                    {
                        "scan_id": "demo-santa-fixed",
                        "label": "Synthetic Web App (After Fix · 91)",
                        "mode": "sample",
                        "score": 91,
                    },
                    {
                        "scan_id": "demo-mcp",
                        "label": "Synthetic MCP & Skill (0)",
                        "mode": "sample",
                        "score": 0,
                    },
                ],
            }


db = Database()

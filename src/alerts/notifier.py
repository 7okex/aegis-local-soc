"""Notificador Push SOAR (Discord / Telegram) con control de cooldown en SQLite."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sqlite3
from typing import Any
import urllib.error
import urllib.parse
import urllib.request


def ensure_notifier_schema(db_path: str = "data/soc.db") -> None:
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS notification_log (
                dedup_key TEXT PRIMARY KEY,
                severity TEXT NOT NULL,
                channel TEXT NOT NULL,
                sent_at TEXT NOT NULL
            );
            """
        )
        conn.commit()


def _is_in_cooldown(db_path: str, dedup_key: str, cooldown_sec: int) -> bool:
    ensure_notifier_schema(db_path)
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=cooldown_sec)
    with sqlite3.connect(db_path) as conn:
        row = conn.execute(
            "SELECT sent_at FROM notification_log WHERE dedup_key = ?",
            (dedup_key,),
        ).fetchone()
    if not row:
        return False
    try:
        last_dt = datetime.strptime(str(row[0]), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        return last_dt >= cutoff
    except ValueError:
        return False


def _record_notification(db_path: str, dedup_key: str, severity: str, channel: str) -> None:
    ensure_notifier_schema(db_path)
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO notification_log (dedup_key, severity, channel, sent_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(dedup_key) DO UPDATE SET
                severity = excluded.severity,
                channel = excluded.channel,
                sent_at = excluded.sent_at;
            """,
            (dedup_key, severity, channel, now_iso),
        )
        conn.commit()


def send_webhook_alert(
    title: str,
    message: str,
    severity: str = "CRITICAL",
    src_ip: str = "0.0.0.0",
    mitre_technique: str = "",
    db_path: str = "data/soc.db",
    cooldown_sec: int = 300,
    webhook_url: str | None = None,
) -> dict[str, Any]:
    """Envía notificación push si la severidad es crítica y no está en ventana de cooldown."""
    sev = severity.strip().upper()
    if sev not in {"CRITICAL", "HIGH"}:
        return {"sent": False, "channel": "none", "reason": "below_severity_threshold"}

    dedup_key = f"{sev}:{src_ip}:{mitre_technique or title}"
    if _is_in_cooldown(db_path, dedup_key, cooldown_sec):
        return {"sent": False, "channel": "none", "reason": "cooldown_active"}

    url = (webhook_url or os.getenv("SOC_WEBHOOK_URL", "")).strip()
    tg_token = os.getenv("SOC_TELEGRAM_BOT_TOKEN", "").strip()
    tg_chat = os.getenv("SOC_TELEGRAM_CHAT_ID", "").strip()

    formatted = (
        f"🚨 **[AEGIS LOCAL SOC // {sev}]** {title}\n"
        f"• **Origen:** `{src_ip}`\n"
        f"• **MITRE:** `{mitre_technique or 'N/A'}`\n"
        f"• **Detalle:** {message}"
    )

    if url:
        payload = json.dumps({"content": formatted, "text": formatted}).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=payload,
            headers={"Content-Type": "application/json", "User-Agent": "Aegis-Local-SOC/2.0"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=6.0) as resp:
                if 200 <= resp.status < 300:
                    _record_notification(db_path, dedup_key, sev, "webhook")
                    return {"sent": True, "channel": "webhook", "reason": "delivered"}
        except (urllib.error.URLError, TimeoutError) as exc:
            return {"sent": False, "channel": "webhook", "reason": str(exc)}

    if tg_token and tg_chat:
        tg_url = f"https://api.telegram.org/bot{tg_token}/sendMessage"
        body = urllib.parse.urlencode({"chat_id": tg_chat, "text": formatted}).encode("utf-8")
        req = urllib.request.Request(tg_url, data=body, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=6.0) as resp:
                if 200 <= resp.status < 300:
                    _record_notification(db_path, dedup_key, sev, "telegram")
                    return {"sent": True, "channel": "telegram", "reason": "delivered"}
        except (urllib.error.URLError, TimeoutError) as exc:
            return {"sent": False, "channel": "telegram", "reason": str(exc)}

    return {"sent": False, "channel": "unconfigured", "reason": "no_webhook_configured"}

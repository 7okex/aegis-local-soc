"""Consultas SQLite, configuración, KPIs y decisiones HITL de la consola SOC."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from src.db.database import ensure_schema

DEFAULT_DB_PATH = "data/soc.db"
SETTINGS_PATH = "config/settings.yaml"
KNOWN_DEVICES_PATH = "config/known_devices.json"
MODEL_PATH = "data/models/isolation_forest.joblib"


def load_settings() -> dict[str, Any]:
    path = Path(SETTINGS_PATH)
    if path.is_file():
        with path.open("r", encoding="utf-8") as fh:
            return yaml.safe_load(fh) or {}
    return {}


def _log_audit(db_path: str, actor: str, event_type: str, target_ip: str, details: str) -> None:
    ensure_schema(db_path)
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with sqlite3.connect(db_path, timeout=10.0) as conn:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(audit_log)").fetchall()}
        if "event_type" in cols and "target_ip" in cols:
            conn.execute(
                "INSERT INTO audit_log (timestamp, actor, event_type, target_ip, details) VALUES (?, ?, ?, ?, ?)",
                (now_iso, actor, event_type, target_ip, details),
            )
        else:
            conn.execute(
                "INSERT INTO audit_log (timestamp, actor, action, target, details) VALUES (?, ?, ?, ?, ?)",
                (now_iso, actor, event_type, target_ip, details),
            )
        conn.commit()


def fetch_alerts(db_path: str | Path, limit: int = 250) -> list[dict[str, Any]]:
    db_str = str(db_path)
    ensure_schema(db_str)
    with sqlite3.connect(db_str, timeout=10.0) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM alerts ORDER BY id DESC LIMIT ?",
            (int(limit),),
        ).fetchall()
    return [dict(r) for r in rows]


def fetch_proposed_actions(db_path: str | Path, limit: int = 200) -> list[dict[str, Any]]:
    db_str = str(db_path)
    ensure_schema(db_str)
    with sqlite3.connect(db_str, timeout=10.0) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """
            SELECT pa.*, a.src_ip AS alert_src_ip, a.severity AS alert_severity,
                   a.mitre_technique AS alert_mitre, a.anomaly_score AS alert_score,
                   a.features_json AS alert_features_json
            FROM proposed_actions pa
            LEFT JOIN alerts a ON pa.alert_id = a.id
            ORDER BY
                CASE UPPER(pa.approval_status) WHEN 'PENDING' THEN 0 ELSE 1 END,
                pa.id DESC
            LIMIT ?
            """,
            (int(limit),),
        ).fetchall()
    return [dict(r) for r in rows]


def fetch_audit_logs(db_path: str | Path, limit: int = 100) -> list[dict[str, Any]]:
    db_str = str(db_path)
    ensure_schema(db_str)
    with sqlite3.connect(db_str, timeout=10.0) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?",
            (int(limit),),
        ).fetchall()
    return [dict(r) for r in rows]


def compute_soc_kpis(
    alerts_or_db: list[dict[str, Any]] | str | Path | None = None,
    actions: list[dict[str, Any]] | None = None,
    *,
    db_path: str | Path | None = None,
    alerts: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Calcula KPIs operativos del SOC aceptando ruta SQLite o listas en memoria."""
    target_db = db_path if db_path is not None else (
        alerts_or_db if isinstance(alerts_or_db, (str, Path)) else None
    )
    if target_db is not None:
        alerts_list = fetch_alerts(target_db, limit=5000)
        actions_list = fetch_proposed_actions(target_db, limit=5000) if actions is None else list(actions)
    else:
        alerts_list = list(alerts if alerts is not None else (alerts_or_db or []))
        actions_list = list(actions or [])

    total_alerts = len(alerts_list)
    critical_count = sum(1 for a in alerts_list if str(a.get("severity") or "").upper() == "CRITICAL")
    high_count = sum(1 for a in alerts_list if str(a.get("severity") or "").upper() == "HIGH")
    high_critical = critical_count + high_count

    triaged_alerts = sum(
        1 for a in alerts_list if str(a.get("status") or "").upper() in ("TRIAGED", "RESOLVED")
    )
    resolved_alerts = sum(
        1 for a in alerts_list if str(a.get("status") or "").upper() == "RESOLVED"
    )
    coverage = round((triaged_alerts / total_alerts) * 100.0, 1) if total_alerts else 0.0

    pending_actions = sum(
        1 for p in actions_list if str(p.get("approval_status") or "").upper() == "PENDING"
    )
    executed_actions = sum(
        1 for p in actions_list if str(p.get("approval_status") or "").upper() in ("APPROVED", "EXECUTED")
    )
    rejected_actions = sum(
        1 for p in actions_list if str(p.get("approval_status") or "").upper() == "REJECTED"
    )

    return {
        "total_alerts": total_alerts,
        "high_critical": high_critical,
        "high_critical_alerts": high_critical,
        "critical_count": critical_count,
        "high_count": high_count,
        "triaged_alerts": triaged_alerts,
        "resolved_alerts": resolved_alerts,
        "triage_coverage_pct": coverage,
        "triage_coverage": int(round(coverage)),
        "pending_actions": pending_actions,
        "executed_actions": executed_actions,
        "rejected_actions": rejected_actions,
        "automation_rate": coverage,
    }


def apply_human_decision(
    *args: Any,
    db_path: str | Path | None = None,
    action_id: int | None = None,
    decision: str | bool | None = None,
    analyst: str = "SENIOR_ANALYST",
    mode: str = "SIMULATED",
    **kwargs: Any,
) -> str:
    """Aplica aprobación o rechazo humano sobre una propuesta SOAR."""
    if args:
        if isinstance(args[0], (str, Path)):
            db_path = args[0]
            if len(args) > 1 and action_id is None:
                action_id = int(args[1])
            if len(args) > 2 and decision is None:
                decision = args[2]
        else:
            action_id = int(args[0])
            if len(args) > 1 and decision is None:
                decision = args[1]
            if len(args) > 2 and db_path is None:
                db_path = args[2]

    db_str = str(db_path or DEFAULT_DB_PATH)
    act_id = int(action_id or 0)
    ensure_schema(db_str)

    if isinstance(decision, bool):
        is_approve = decision
    else:
        norm = str(decision or "APPROVE").strip().upper()
        is_approve = norm in ("APPROVE", "APPROVED", "EXECUTE", "EXECUTED", "ACCEPT", "TRUE", "1")

    final_status = "EXECUTED" if is_approve else "REJECTED"
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    target_ip = "UNKNOWN"
    cmd_preview = ""

    with sqlite3.connect(db_str, timeout=10.0) as conn:
        row = conn.execute(
            "SELECT alert_id, target_ip, COALESCE(command_preview, firewall_command, '') FROM proposed_actions WHERE id = ?",
            (act_id,),
        ).fetchone()
        alert_id = None
        if row:
            alert_id = row[0]
            target_ip = str(row[1] or "UNKNOWN")
            cmd_preview = str(row[2] or "")

        conn.execute(
            """
            UPDATE proposed_actions
            SET approval_status = ?, reviewed_by = ?, reviewed_at = ?, executed_at = ?
            WHERE id = ?
            """,
            (final_status, analyst, now_iso, now_iso if is_approve else None, act_id),
        )
        if is_approve and alert_id:
            conn.execute(
                "UPDATE alerts SET status = 'RESOLVED' WHERE id = ?",
                (int(alert_id),),
            )
        conn.commit()

    _log_audit(
        db_str,
        analyst,
        f"SOAR_{final_status}",
        target_ip,
        f"Propuesta #{act_id} -> {final_status} (modo {mode}) | {cmd_preview[:140]}",
    )
    return f"{final_status}: Propuesta #{act_id} sobre {target_ip} firmada ({mode})."

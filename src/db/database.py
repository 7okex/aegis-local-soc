"""Gestión de persistencia SQLite en modo WAL para el bus de eventos del SOC."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from src.db.models import ActionProposal, AlertRecord

DEFAULT_DB_PATH = "data/soc.db"

SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    dst_ip_sample TEXT,
    anomaly_score REAL NOT NULL,
    features_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'NEW',
    severity TEXT,
    mitre_technique TEXT,
    agent_summary TEXT
);

CREATE TABLE IF NOT EXISTS proposed_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL REFERENCES alerts(id),
    created_at TEXT NOT NULL,
    action_type TEXT NOT NULL,
    target_ip TEXT NOT NULL,
    command_preview TEXT NOT NULL,
    rationale TEXT NOT NULL,
    approval_status TEXT DEFAULT 'PENDING',
    executed_at TEXT
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    actor TEXT NOT NULL,
    event_type TEXT NOT NULL,
    target_ip TEXT,
    details TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_src_ip ON alerts(src_ip);
CREATE INDEX IF NOT EXISTS idx_proposed_actions_status ON proposed_actions(approval_status);
CREATE INDEX IF NOT EXISTS idx_audit_log_timestamp ON audit_log(timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_log_event_type ON audit_log(event_type);
"""


@contextmanager
def get_connection(db_path: str = DEFAULT_DB_PATH) -> Iterator[sqlite3.Connection]:
    """Abre una conexión SQLite segura en modo WAL con commit/rollback automático."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(str(path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: str = DEFAULT_DB_PATH) -> str:
    """Crea las tablas e índices requeridos y verifica el modo WAL. Devuelve el journal_mode."""
    with get_connection(db_path) as conn:
        conn.executescript(SCHEMA_SQL)
        row = conn.execute("PRAGMA journal_mode;").fetchone()
        journal_mode = str(row[0]).lower() if row else "unknown"
    return journal_mode


def insert_alert(alert: AlertRecord, db_path: str = DEFAULT_DB_PATH) -> int:
    """Inserta una alerta en `alerts` y devuelve su ID autogenerado."""
    sql = """
        INSERT INTO alerts (
            timestamp, src_ip, dst_ip_sample, anomaly_score,
            features_json, status, severity, mitre_technique, agent_summary
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            sql,
            (
                alert.timestamp,
                alert.src_ip,
                alert.dst_ip_sample,
                alert.anomaly_score,
                alert.features_json,
                alert.status,
                alert.severity,
                alert.mitre_technique,
                alert.agent_summary,
            ),
        )
        assert cursor.lastrowid is not None
        return int(cursor.lastrowid)


def fetch_alerts(
    db_path: str = DEFAULT_DB_PATH,
    status: str | None = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """Consulta alertas ordenadas de más reciente a más antigua mediante SQL parametrizado."""
    with get_connection(db_path) as conn:
        if status is not None:
            rows = conn.execute(
                "SELECT * FROM alerts WHERE status = ? ORDER BY id DESC LIMIT ?",
                (status, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM alerts ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]


def update_alert_triage(
    alert_id: int,
    severity: str,
    mitre_technique: str,
    agent_summary: str,
    status: str = "TRIAGED",
    db_path: str = DEFAULT_DB_PATH,
) -> None:
    """Actualiza el diagnóstico técnico de una alerta tras el análisis del agente."""
    sql = """
        UPDATE alerts
        SET severity = ?, mitre_technique = ?, agent_summary = ?, status = ?
        WHERE id = ?
    """
    with get_connection(db_path) as conn:
        conn.execute(sql, (severity, mitre_technique, agent_summary, status, alert_id))


def insert_proposed_action(proposal: ActionProposal, db_path: str = DEFAULT_DB_PATH) -> int:
    """Registra una propuesta de contención en estado PENDING (Human-in-the-Loop)."""
    sql = """
        INSERT INTO proposed_actions (
            alert_id, created_at, action_type, target_ip,
            command_preview, rationale, approval_status, executed_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            sql,
            (
                proposal.alert_id,
                proposal.created_at,
                proposal.action_type,
                proposal.target_ip,
                proposal.command_preview,
                proposal.rationale,
                proposal.approval_status,
                proposal.executed_at,
            ),
        )
        assert cursor.lastrowid is not None
        return int(cursor.lastrowid)


def fetch_proposed_actions(
    db_path: str = DEFAULT_DB_PATH,
    approval_status: str | None = "PENDING",
) -> list[dict[str, Any]]:
    """Obtiene propuestas de acción filtradas por estado de aprobación."""
    with get_connection(db_path) as conn:
        if approval_status is not None:
            rows = conn.execute(
                "SELECT * FROM proposed_actions WHERE approval_status = ? ORDER BY id DESC",
                (approval_status,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM proposed_actions ORDER BY id DESC"
            ).fetchall()
        return [dict(r) for r in rows]


def update_action_approval(
    action_id: int,
    approval_status: str,
    db_path: str = DEFAULT_DB_PATH,
) -> None:
    """Actualiza el estado de aprobación humana de una propuesta de acción."""
    executed_at = (
        datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        if approval_status == "EXECUTED"
        else None
    )
    sql = """
        UPDATE proposed_actions
        SET approval_status = ?, executed_at = COALESCE(?, executed_at)
        WHERE id = ?
    """
    with get_connection(db_path) as conn:
        conn.execute(sql, (approval_status, executed_at, action_id))


def insert_audit_log(
    actor: str,
    event_type: str,
    details: str,
    target_ip: str | None = None,
    db_path: str = DEFAULT_DB_PATH,
    timestamp: str | None = None,
) -> int:
    """Registra un evento de auditoría ENS/RGPD en `audit_log` mediante SQL parametrizado."""
    event_ts = timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    sql = """
        INSERT INTO audit_log (timestamp, actor, event_type, target_ip, details)
        VALUES (?, ?, ?, ?, ?)
    """
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            sql,
            (event_ts, actor.strip(), event_type.strip(), target_ip, details.strip()),
        )
        assert cursor.lastrowid is not None
        return int(cursor.lastrowid)


def fetch_audit_logs(
    db_path: str = DEFAULT_DB_PATH,
    limit: int = 100,
) -> list[dict[str, Any]]:
    """Consulta registros recientes de `audit_log` ordenados del más reciente al más antiguo."""
    safe_limit = max(1, min(int(limit), 1000))
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?",
            (safe_limit,),
        ).fetchall()
        return [dict(r) for r in rows]


def purge_expired_records(
    retention_days: int = 30,
    db_path: str = DEFAULT_DB_PATH,
) -> dict[str, int]:
    """Elimina registros expirados de SQLite respetando integridad referencial (principio RGPD)."""
    if retention_days < 0:
        raise ValueError("retention_days debe ser mayor o igual que 0.")

    cutoff_dt = datetime.now(timezone.utc) - timedelta(days=int(retention_days))
    cutoff_iso = cutoff_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    with get_connection(db_path) as conn:
        del_actions = conn.execute(
            """
            DELETE FROM proposed_actions
            WHERE created_at < ?
               OR alert_id IN (SELECT id FROM alerts WHERE timestamp < ?)
            """,
            (cutoff_iso, cutoff_iso),
        ).rowcount
        del_alerts = conn.execute(
            "DELETE FROM alerts WHERE timestamp < ?",
            (cutoff_iso,),
        ).rowcount
        del_audit = conn.execute(
            "DELETE FROM audit_log WHERE timestamp < ?",
            (cutoff_iso,),
        ).rowcount

    return {
        "proposed_actions": int(del_actions or 0),
        "alerts": int(del_alerts or 0),
        "audit_log": int(del_audit or 0),
    }


if __name__ == "__main__":
    mode = init_db(DEFAULT_DB_PATH)
    print(f"[OK] Base de datos inicializada en '{DEFAULT_DB_PATH}' (journal_mode={mode})")

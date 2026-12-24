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

TABLES_SQL = """
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT '',
    window_start TEXT NOT NULL DEFAULT '',
    window_end TEXT NOT NULL DEFAULT '',
    src_ip TEXT NOT NULL DEFAULT '0.0.0.0',
    dst_ip_sample TEXT,
    anomaly_score REAL NOT NULL DEFAULT 0.0,
    features_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'NEW',
    severity TEXT,
    mitre_technique TEXT,
    agent_summary TEXT
);

CREATE TABLE IF NOT EXISTS proposed_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER REFERENCES alerts(id),
    created_at TEXT NOT NULL DEFAULT '',
    action_type TEXT NOT NULL DEFAULT 'BLOCK_IP',
    target_ip TEXT NOT NULL DEFAULT '0.0.0.0',
    command_preview TEXT NOT NULL DEFAULT '',
    rationale TEXT NOT NULL DEFAULT '',
    firewall_command TEXT NOT NULL DEFAULT '',
    justification TEXT NOT NULL DEFAULT '',
    approval_status TEXT NOT NULL DEFAULT 'PENDING',
    reviewed_by TEXT,
    reviewed_at TEXT,
    executed_at TEXT
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    actor TEXT NOT NULL,
    event_type TEXT NOT NULL,
    target_ip TEXT,
    details TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS hunt_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    hunt_type TEXT NOT NULL,
    suspect_ip TEXT NOT NULL,
    target_ip TEXT NOT NULL,
    beacon_count INTEGER NOT NULL DEFAULT 0,
    mean_interval_sec REAL NOT NULL DEFAULT 0.0,
    cv_jitter REAL NOT NULL DEFAULT 1.0,
    mitre_technique TEXT NOT NULL,
    confidence TEXT NOT NULL DEFAULT 'HIGH',
    hypothesis_summary TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notification_log (
    dedup_key TEXT PRIMARY KEY,
    severity TEXT NOT NULL,
    channel TEXT NOT NULL,
    sent_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cti_indicators (
    indicator TEXT PRIMARY KEY,
    indicator_type TEXT NOT NULL DEFAULT 'ip',
    source TEXT NOT NULL,
    confidence_score INTEGER NOT NULL DEFAULT 50,
    tags TEXT NOT NULL DEFAULT '',
    raw_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL
);
"""

TRIGGER_SQL = """
CREATE TRIGGER IF NOT EXISTS trg_alerts_sync_timestamps
AFTER INSERT ON alerts
BEGIN
    UPDATE alerts
    SET timestamp = COALESCE(
            NULLIF(NEW.timestamp, ''),
            NULLIF(NEW.created_at, ''),
            NULLIF(NEW.window_start, ''),
            strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
        ),
        created_at = COALESCE(
            NULLIF(NEW.created_at, ''),
            NULLIF(NEW.timestamp, ''),
            NULLIF(NEW.window_start, ''),
            strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
        )
    WHERE id = NEW.id;
END;
"""

INDEXES_SQL = """
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_src_ip ON alerts(src_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_created_at ON alerts(created_at);
CREATE INDEX IF NOT EXISTS idx_proposed_actions_status ON proposed_actions(approval_status);
CREATE INDEX IF NOT EXISTS idx_audit_log_timestamp ON audit_log(timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_log_event_type ON audit_log(event_type);
CREATE INDEX IF NOT EXISTS idx_hunt_findings_created_at ON hunt_findings(created_at);
"""

SCHEMA_SQL = "\n".join(("PRAGMA journal_mode=WAL;", "PRAGMA foreign_keys=ON;", TABLES_SQL, TRIGGER_SQL, INDEXES_SQL))

_ALERT_MIGRATION_COLS: dict[str, str] = {
    "timestamp": "TEXT NOT NULL DEFAULT ''",
    "created_at": "TEXT NOT NULL DEFAULT ''",
    "window_start": "TEXT NOT NULL DEFAULT ''",
    "window_end": "TEXT NOT NULL DEFAULT ''",
    "dst_ip_sample": "TEXT",
    "anomaly_score": "REAL NOT NULL DEFAULT 0.0",
    "features_json": "TEXT NOT NULL DEFAULT '{}'",
    "status": "TEXT NOT NULL DEFAULT 'NEW'",
    "severity": "TEXT",
    "mitre_technique": "TEXT",
    "agent_summary": "TEXT",
}

_ACTION_MIGRATION_COLS: dict[str, str] = {
    "command_preview": "TEXT DEFAULT ''",
    "rationale": "TEXT DEFAULT ''",
    "firewall_command": "TEXT DEFAULT ''",
    "justification": "TEXT DEFAULT ''",
    "reviewed_by": "TEXT",
    "reviewed_at": "TEXT",
    "executed_at": "TEXT",
}


def _sync_missing_columns(conn: sqlite3.Connection, table: str, required: dict[str, str]) -> None:
    existing = {row[1] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    for col, col_def in required.items():
        if col not in existing:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {col_def};")


def _migrate_legacy_alerts_if_needed(conn: sqlite3.Connection) -> None:
    """Reconstruye `alerts` si `timestamp` es NOT NULL sin default, preservando FKs."""
    cols_info = conn.execute("PRAGMA table_info(alerts)").fetchall()
    ts_col = next((c for c in cols_info if c[1] == "timestamp"), None)
    if ts_col is None or not (int(ts_col[3]) == 1 and ts_col[4] is None):
        return

    existing_cols = {c[1] for c in cols_info}
    has_created_at = "created_at" in existing_cols
    has_win_start = "window_start" in existing_cols
    has_win_end = "window_end" in existing_cols
    created_expr = "COALESCE(NULLIF(created_at, ''), timestamp, '')" if has_created_at else "COALESCE(timestamp, '')"
    win_start_expr = "COALESCE(window_start, '')" if has_win_start else "''"
    win_end_expr = "COALESCE(window_end, '')" if has_win_end else "''"

    # Deben ejecutarse fuera de transacción para que SQLite no reescriba FKs a _alerts_legacy.
    conn.execute("PRAGMA foreign_keys=OFF;")
    conn.execute("PRAGMA legacy_alter_table=ON;")
    conn.execute("BEGIN;")
    try:
        conn.execute("ALTER TABLE alerts RENAME TO _alerts_legacy;")
        conn.execute(
            """
            CREATE TABLE alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL DEFAULT '',
                window_start TEXT NOT NULL DEFAULT '',
                window_end TEXT NOT NULL DEFAULT '',
                src_ip TEXT NOT NULL DEFAULT '0.0.0.0',
                dst_ip_sample TEXT,
                anomaly_score REAL NOT NULL DEFAULT 0.0,
                features_json TEXT NOT NULL DEFAULT '{}',
                status TEXT NOT NULL DEFAULT 'NEW',
                severity TEXT,
                mitre_technique TEXT,
                agent_summary TEXT
            );
            """
        )
        conn.execute(
            f"""
            INSERT INTO alerts (
                id, timestamp, created_at, window_start, window_end,
                src_ip, dst_ip_sample, anomaly_score, features_json,
                status, severity, mitre_technique, agent_summary
            )
            SELECT
                id,
                COALESCE(timestamp, ''),
                {created_expr},
                {win_start_expr},
                {win_end_expr},
                COALESCE(src_ip, '0.0.0.0'),
                dst_ip_sample,
                COALESCE(anomaly_score, 0.0),
                COALESCE(features_json, '{{}}'),
                COALESCE(status, 'NEW'),
                severity,
                mitre_technique,
                agent_summary
            FROM _alerts_legacy;
            """
        )
        conn.execute("DROP TABLE _alerts_legacy;")
        conn.execute("COMMIT;")
    except Exception:
        conn.execute("ROLLBACK;")
        raise
    finally:
        conn.execute("PRAGMA legacy_alter_table=OFF;")
        conn.execute("PRAGMA foreign_keys=ON;")


@contextmanager
def get_connection(db_path: str | Path = DEFAULT_DB_PATH) -> Iterator[sqlite3.Connection]:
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


def init_db(db_path: str | Path = DEFAULT_DB_PATH) -> str:
    """Crea y migra de forma idempotente todas las tablas, triggers e índices en modo WAL."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(str(path), timeout=10.0, isolation_level=None)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA synchronous=NORMAL;")

        # 1) Crear tablas base si no existen
        for stmt in TABLES_SQL.split(";"):
            clean = stmt.strip()
            if clean:
                conn.execute(clean + ";")

        # 2) Migración segura de `alerts` legacy (con PRAGMAs fuera de transacción)
        _migrate_legacy_alerts_if_needed(conn)

        # 3) Completar columnas faltantes, sincronizar timestamps y crear trigger/índices
        conn.execute("BEGIN;")
        try:
            _sync_missing_columns(conn, "alerts", _ALERT_MIGRATION_COLS)
            _sync_missing_columns(conn, "proposed_actions", _ACTION_MIGRATION_COLS)
            conn.execute(
                "UPDATE alerts SET created_at = timestamp WHERE (created_at IS NULL OR created_at = '') AND timestamp != '';"
            )
            conn.execute(
                "UPDATE alerts SET timestamp = created_at WHERE (timestamp IS NULL OR timestamp = '') AND created_at != '';"
            )
            conn.execute(TRIGGER_SQL.strip())
            for stmt in INDEXES_SQL.split(";"):
                clean = stmt.strip()
                if clean:
                    conn.execute(clean + ";")
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise

        conn.execute("PRAGMA foreign_keys=ON;")
        row = conn.execute("PRAGMA journal_mode;").fetchone()
        return str(row[0]).lower() if row else "unknown"
    finally:
        conn.close()


def ensure_schema(db_path: str | Path = DEFAULT_DB_PATH) -> None:
    """Alias canónico e idempotente de inicialización/migración SQLite."""
    init_db(db_path)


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

"""Pruebas del esquema SQLite unificado, migración legacy e higiene de dependencias."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from src.db.database import ensure_schema, init_db

EXPECTED_TABLES = {
    "alerts",
    "proposed_actions",
    "audit_log",
    "hunt_findings",
    "notification_log",
    "cti_indicators",
}


def test_init_db_creates_all_six_tables_and_trigger_idempotently(tmp_path: Path) -> None:
    db_file = tmp_path / "soc.db"
    assert init_db(db_file) == "wal"
    ensure_schema(db_file)

    with sqlite3.connect(db_file) as conn:
        tables = {
            r[0]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        triggers = {
            r[0]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall()
        }

    assert EXPECTED_TABLES.issubset(tables)
    assert "trg_alerts_sync_timestamps" in triggers


def test_legacy_alerts_migration_preserves_rows_and_foreign_keys(tmp_path: Path) -> None:
    db_file = tmp_path / "legacy.db"
    with sqlite3.connect(db_file) as conn:
        conn.executescript(
            """
            CREATE TABLE alerts (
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
            CREATE TABLE proposed_actions (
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
            INSERT INTO alerts (timestamp, src_ip, anomaly_score, features_json, status)
            VALUES ('2026-12-01T10:00:00Z', '192.168.1.50', -0.21, '{}', 'NEW');
            INSERT INTO proposed_actions (alert_id, created_at, action_type, target_ip, command_preview, rationale)
            VALUES (1, '2026-12-01T10:00:05Z', 'BLOCK_IP', '192.168.1.50', 'ufw deny from 192.168.1.50', 'test');
            """
        )

    ensure_schema(db_file)

    with sqlite3.connect(db_file) as conn:
        conn.execute("PRAGMA foreign_keys=ON;")
        assert conn.execute("PRAGMA foreign_key_check;").fetchall() == []
        row = conn.execute("SELECT timestamp, created_at, src_ip FROM alerts WHERE id = 1").fetchone()
        assert row == ("2026-12-01T10:00:00Z", "2026-12-01T10:00:00Z", "192.168.1.50")

        # Insertar solo con created_at y verificar sincronización automática
        conn.execute(
            "INSERT INTO alerts (created_at, src_ip, anomaly_score, features_json) VALUES (?, ?, ?, ?)",
            ("2026-12-02T12:00:00Z", "192.168.1.60", -0.15, "{}"),
        )
        synced = conn.execute("SELECT timestamp, created_at FROM alerts WHERE src_ip = '192.168.1.60'").fetchone()
        assert synced == ("2026-12-02T12:00:00Z", "2026-12-02T12:00:00Z")

        # Columnas añadidas en proposed_actions
        pa_cols = {r[1] for r in conn.execute("PRAGMA table_info(proposed_actions)").fetchall()}
        assert {"firewall_command", "justification", "reviewed_by", "reviewed_at"}.issubset(pa_cols)


def test_single_schema_definition_and_no_ui_import_in_sensor() -> None:
    repo_files = [
        p
        for folder in ("src", "scripts")
        for p in sorted(Path(folder).rglob("*.py"))
    ]
    create_hits = [
        str(p)
        for p in repo_files
        if "CREATE TABLE" in p.read_text(encoding="utf-8", errors="replace")
    ]
    assert create_hits == ["src/db/database.py"]

    sensor_text = Path("src/sensor/live_capture.py").read_text(encoding="utf-8")
    assert "src.ui.app" not in sensor_text

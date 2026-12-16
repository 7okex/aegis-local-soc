"""Tests Integrales v2.0 (Etapa 11): SOAR Escalation, Notifier, Live Sensor, ENS Report y Demo Chain."""

from __future__ import annotations

import sqlite3

from scripts.export_incident_report import build_ens_markdown_report
from scripts.simulate_attack_chain import run_attack_chain_demo
from src.alerts.notifier import send_webhook_alert
from src.agents.hunter_agent import run_proactive_hunt
from src.sensor.live_capture import compute_shannon_entropy, process_packet_batch
from src.ui.app import ensure_schema


def test_soar_escalation_respects_whitelist_and_creates_pending_action(tmp_path) -> None:
    db_file = str(tmp_path / "soar_hunt.db")
    ensure_schema(db_file)

    with sqlite3.connect(db_file) as conn:
        for i in range(4):
            ts = f"2026-12-16T11:0{i}:00Z"
            conn.execute(
                """
                INSERT INTO alerts (created_at, window_start, window_end, src_ip, dst_ip_sample, anomaly_score, features_json, status)
                VALUES (?, ?, ?, '192.168.1.99', '185.220.101.4', -0.4, '{}', 'NEW')
                """,
                (ts, ts, ts),
            )
            conn.execute(
                """
                INSERT INTO alerts (created_at, window_start, window_end, src_ip, dst_ip_sample, anomaly_score, features_json, status)
                VALUES (?, ?, ?, '192.168.1.1', '8.8.8.8', -0.2, '{}', 'NEW')
                """,
                (ts, ts, ts),
            )
        conn.commit()

    res = run_proactive_hunt(db_path=db_file)
    assert res["findings_count"] == 2
    assert res["soar_escalations"] == 1

    with sqlite3.connect(db_file) as conn:
        actions = conn.execute("SELECT target_ip, approval_status FROM proposed_actions").fetchall()
        assert len(actions) == 1
        assert actions[0] == ("192.168.1.99", "PENDING")


def test_live_sensor_and_webhook_cooldown(tmp_path) -> None:
    db_file = str(tmp_path / "sensor_e2e.db")
    assert compute_shannon_entropy("a8f92k19x7zq3m9p") > 3.5

    pkts = [
        {"src_ip": "10.0.0.44", "dst_ip": "10.0.0.5", "length": 64, "dst_port": 2000 + p, "tcp_flags": "SYN"}
        for p in range(35)
    ]
    stats = process_packet_batch(pkts, db_path=db_file)
    assert stats["windows_evaluated"] == 1
    assert stats["alerts_created"] == 1

    n1 = send_webhook_alert("Test", "Msg", severity="LOW", db_path=db_file)
    assert n1["reason"] == "below_severity_threshold"


def test_full_attack_chain_and_ens_report(tmp_path) -> None:
    db_file = str(tmp_path / "demo_chain.db")
    summary = run_attack_chain_demo(db_path=db_file)
    assert summary["sensor_alerts"] >= 1
    assert summary["hunt_findings"] >= 2
    assert summary["soar_escalations"] >= 1

    md_report = build_ens_markdown_report(db_path=db_file)
    assert "Hallazgos Proactivos de Caza" in md_report
    assert "C2_BEACONING" in md_report

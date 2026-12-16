"""Tests Fase 2 (Etapa 10): Threat Hunting Proactivo (C2 Beaconing y DNS Tunneling)."""

from __future__ import annotations

import json
import sqlite3

from src.agents.hunter_agent import analyze_c2_beaconing, run_proactive_hunt
from src.ui.app import ensure_schema


def test_c2_beaconing_coefficient_of_variation() -> None:
    c2_timestamps = [1000.0, 1060.5, 1119.8, 1180.2, 1240.0]
    res_c2 = analyze_c2_beaconing(c2_timestamps)
    assert res_c2 is not None
    assert res_c2["detected"] is True
    assert res_c2["beacon_count"] == 5
    assert res_c2["cv_jitter"] < 0.05

    human_timestamps = [1000.0, 1005.0, 1090.0, 1092.0, 1450.0]
    res_human = analyze_c2_beaconing(human_timestamps)
    assert res_human is None


def test_proactive_hunt_end_to_end_c2_and_dns(tmp_path) -> None:
    db_file = str(tmp_path / "hunt_test.db")
    ensure_schema(db_file)

    with sqlite3.connect(db_file) as conn:
        for idx, sec in enumerate(["00", "30", "00", "30"]):
            minute = "01" if idx < 2 else "02"
            ts = f"2026-12-16T10:{minute}:{sec}Z"
            conn.execute(
                """
                INSERT INTO alerts (
                    created_at, window_start, window_end, src_ip, dst_ip_sample,
                    anomaly_score, features_json, status
                ) VALUES (?, ?, ?, '192.168.1.55', '185.220.101.4', -0.45, ?, 'NEW')
                """,
                (ts, ts, ts, json.dumps({"dns_entropy": 3.85})),
            )
        conn.commit()

    report = run_proactive_hunt(db_path=db_file)
    assert report["findings_count"] == 2
    hunt_types = {f["hunt_type"] for f in report["findings"]}
    assert "C2_BEACONING" in hunt_types
    assert "SLOW_DNS_TUNNELING" in hunt_types

"""Simulador Controlado de Cadena de Ataque Multi-Etapa para Demo y Validación E2E."""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import json
import sqlite3
from typing import Any

from src.agents.hunter_agent import run_proactive_hunt
from src.cti.enricher import upsert_cti_indicator
from src.db.database import init_db
from src.sensor.live_capture import process_packet_batch
from src.ui.app import enrich_triaged_alerts_with_cti, ensure_schema, run_stage2_triage


def run_attack_chain_demo(db_path: str = "data/soc.db") -> dict[str, Any]:
    """Simula escaneo de puertos, C2 Beaconing periódico y exfiltración DNS lenta."""
    init_db(db_path)
    ensure_schema(db_path)

    c2_ip = "45.155.205.93"
    upsert_cti_indicator(
        db_path=db_path,
        indicator=c2_ip,
        source="feodo_tracker_c2",
        confidence_score=96,
        tags=["c2", "demo_scenario"],
    )

    scan_packets = [
        {
            "src_ip": "192.168.1.77",
            "dst_ip": "192.168.1.10",
            "length": 60,
            "dst_port": 1000 + p,
            "tcp_flags": "SYN",
        }
        for p in range(45)
    ]
    sensor_res = process_packet_batch(scan_packets, db_path=db_path)

    base_dt = datetime.now(timezone.utc) - timedelta(minutes=3)
    with sqlite3.connect(db_path) as conn:
        valid_cols = {r[1] for r in conn.execute("PRAGMA table_info(alerts)").fetchall()}
        for i in range(4):
            ts = (base_dt + timedelta(seconds=30 * i)).strftime("%Y-%m-%dT%H:%M:%SZ")
            row_data = {
                "timestamp": ts,
                "created_at": ts,
                "window_start": ts,
                "window_end": ts,
                "src_ip": "192.168.1.88",
                "dst_ip_sample": c2_ip,
                "anomaly_score": -0.32,
                "features_json": json.dumps({"dns_entropy": 4.05, "packet_count": 12}),
                "status": "NEW",
            }
            filtered = {k: v for k, v in row_data.items() if k in valid_cols}
            cols_sql = ", ".join(filtered.keys())
            placeholders = ", ".join("?" for _ in filtered)
            conn.execute(
                f"INSERT INTO alerts ({cols_sql}) VALUES ({placeholders})",
                tuple(filtered.values()),
            )
        conn.commit()

    triaged_count = run_stage2_triage(db_path=db_path, use_llm=False)
    cti_hits = enrich_triaged_alerts_with_cti(db_path=db_path)
    hunt_report = run_proactive_hunt(db_path=db_path)

    return {
        "sensor_alerts": sensor_res["alerts_created"],
        "triaged_count": triaged_count,
        "cti_hits": cti_hits,
        "hunt_findings": hunt_report["findings_count"],
        "soar_escalations": hunt_report.get("soar_escalations", 0),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Ejecuta cadena de ataque simulada en Aegis Local SOC.")
    parser.add_argument("--db-path", default="data/soc.db", help="Base de datos SQLite objetivo")
    args = parser.parse_args()
    summary = run_attack_chain_demo(db_path=args.db_path)
    print("=== SIMULACIÓN DE CADENA DE ATAQUE COMPLETADA ===")
    for k, v in summary.items():
        print(f"  - {k}: {v}")

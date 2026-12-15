"""Simulador Purple Team para validación reproducible (Replay) y sondas de laboratorio (Live)."""

from __future__ import annotations

import argparse
import asyncio
import json
import random
import socket
import sqlite3
import string
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from src.agents.autonomous_worker import process_pending_alerts
from src.agents.llm_provider import load_soc_dependencies, load_soc_settings
from src.agents.tools import SOCDependencies
from src.db.database import DEFAULT_DB_PATH, init_db, insert_alert
from src.db.models import AlertRecord, FlowWindow
from src.ml.detector import AnomalyDetector
from src.ml.rules_engine import combine_hybrid_score, evaluate_rules


def build_attack_killchain_windows(
    attacker_ip: str = "192.168.1.214",
    target_ip: str = "192.168.1.10",
    c2_server_ip: str = "198.51.100.77",
) -> list[FlowWindow]:
    """Construye 4 ventanas FlowWindow secuenciales representando un ataque multi-etapa."""
    base_time = datetime.now(timezone.utc) - timedelta(minutes=4)

    def _ts(offset_seconds: int) -> str:
        return (base_time + timedelta(seconds=offset_seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")

    return [
        # Fase 1: Reconocimiento (T1046 - TCP SYN Stealth Scan)
        FlowWindow(
            window_start=_ts(0),
            window_end=_ts(10),
            src_ip=attacker_ip,
            dst_ip_sample=target_ip,
            packet_count=96,
            byte_count=5760,
            unique_dst_ips=1,
            unique_dst_ports=80,
            syn_ack_ratio=48.0,
            avg_packet_size=60.0,
            dns_query_count=0,
            max_dns_entropy=0.0,
        ),
        # Fase 2: Acceso a Credenciales (T1110 - Fuerza Bruta SSH/RDP)
        FlowWindow(
            window_start=_ts(30),
            window_end=_ts(40),
            src_ip=attacker_ip,
            dst_ip_sample=target_ip,
            packet_count=65,
            byte_count=8450,
            unique_dst_ips=1,
            unique_dst_ports=2,
            syn_ack_ratio=1.2,
            avg_packet_size=130.0,
            dns_query_count=0,
            max_dns_entropy=0.0,
        ),
        # Fase 3: Comando y Control (T1071.004 - DNS Tunneling / DGA)
        FlowWindow(
            window_start=_ts(60),
            window_end=_ts(70),
            src_ip=attacker_ip,
            dst_ip_sample="8.8.8.8",
            packet_count=28,
            byte_count=3920,
            unique_dst_ips=1,
            unique_dst_ports=1,
            syn_ack_ratio=0.0,
            avg_packet_size=140.0,
            dns_query_count=24,
            max_dns_entropy=4.35,
        ),
        # Fase 4: Exfiltración de Datos (T1048 - Transferencia saliente masiva)
        FlowWindow(
            window_start=_ts(90),
            window_end=_ts(100),
            src_ip=attacker_ip,
            dst_ip_sample=c2_server_ip,
            packet_count=620,
            byte_count=868_000,
            unique_dst_ips=1,
            unique_dst_ports=1,
            syn_ack_ratio=0.05,
            avg_packet_size=1400.0,
            dns_query_count=0,
            max_dns_entropy=0.0,
        ),
    ]


def purge_attacker_records(db_path: str, attacker_ip: str) -> None:
    """Elimina registros previos de una IP simulada para ejecutar una demo limpia."""
    conn = sqlite3.connect(db_path, timeout=10.0)
    try:
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute(
            """
            DELETE FROM proposed_actions
            WHERE alert_id IN (SELECT id FROM alerts WHERE src_ip = ?)
            """,
            (attacker_ip,),
        )
        conn.execute("DELETE FROM alerts WHERE src_ip = ?", (attacker_ip,))
        conn.commit()
    finally:
        conn.close()


def run_purple_team_replay(
    db_path: str = DEFAULT_DB_PATH,
    config_path: str = "config/settings.yaml",
    attacker_ip: str = "192.168.1.214",
    target_ip: str = "192.168.1.10",
    auto_triage: bool = True,
    use_llm: bool = False,
    reset_previous: bool = True,
) -> dict[str, int | list[int]]:
    """Inyecta la cadena de ataque de 4 fases en SQLite y ejecuta el triaje autónomo."""
    init_db(db_path)
    if reset_previous:
        purge_attacker_records(db_path=db_path, attacker_ip=attacker_ip)

    windows = build_attack_killchain_windows(attacker_ip=attacker_ip, target_ip=target_ip)

    ml_scores: list[float] = [-0.15] * len(windows)
    try:
        if Path(config_path).is_file():
            detector = AnomalyDetector(config_path=config_path)
            scored = detector.score_windows(windows)
            ml_scores = [s for _, s in scored]
    except FileNotFoundError:
        pass

    inserted_ids: list[int] = []
    for window, raw_ml_score in zip(windows, ml_scores):
        matched_rules = evaluate_rules(window)
        hybrid_score = combine_hybrid_score(raw_ml_score, matched_rules)

        alert = AlertRecord.from_flow_window(window, anomaly_score=hybrid_score)
        payload = json.loads(alert.features_json)
        payload["matched_rules"] = [m.to_dict() for m in matched_rules]
        payload["simulation_tag"] = "PURPLE_TEAM_KILLCHAIN"
        alert.features_json = json.dumps(payload, ensure_ascii=False)

        alert_id = insert_alert(alert, db_path=db_path)
        inserted_ids.append(alert_id)

    triaged_count = 0
    if auto_triage:
        if Path(config_path).is_file():
            base_deps = load_soc_dependencies(config_path)
            deps = SOCDependencies(
                db_path=db_path,
                known_devices_path=base_deps.known_devices_path,
                whitelist_ips=base_deps.whitelist_ips,
                audit_enabled=base_deps.audit_enabled,
            )
        else:
            deps = SOCDependencies(db_path=db_path)
        triaged_count = asyncio.run(process_pending_alerts(deps=deps, use_llm=use_llm))

    return {
        "alerts_injected": len(inserted_ids),
        "alerts_triaged": triaged_count,
        "alert_ids": inserted_ids,
    }


def run_live_lab_probe(
    target_ip: str,
    confirm_lab: bool,
    port_count: int = 24,
    dns_queries: int = 8,
) -> dict[str, int | str]:
    """Emite sondas de red reales controladas en entorno de laboratorio VMware."""
    if not confirm_lab:
        raise PermissionError(
            "Modo 'live-probe' bloqueado por seguridad: añade --confirm-lab para confirmar "
            "que el destino pertenece a tu laboratorio aislado."
        )

    # 1. Sonda de descubrimiento de puertos TCP (T1046)
    probed_ports = 0
    for port in range(1025, 1025 + port_count):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.05)
            sock.connect_ex((target_ip, port))
            probed_ports += 1

    # 2. Sonda de consultas DNS con subdominios DGA de alta entropía (T1071.004)
    rng = random.Random(2026)
    alphabet = string.ascii_lowercase + string.digits
    sent_dns = 0
    for _ in range(dns_queries):
        label = "".join(rng.choices(alphabet, k=26))
        fqdn = f"{label}.lab-purple-sim.local"
        try:
            socket.gethostbyname(fqdn)
        except socket.gaierror:
            pass
        sent_dns += 1
        time.sleep(0.03)

    return {
        "target_ip": target_ip,
        "tcp_ports_probed": probed_ports,
        "dns_dga_queries_sent": sent_dns,
    }


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Simulador Purple Team para Local Agentic SOC."
    )
    parser.add_argument(
        "--mode",
        choices=("replay", "live-probe"),
        default="replay",
        help="replay: inyecta kill-chain en SQLite | live-probe: envía tráfico real en laboratorio",
    )
    parser.add_argument("--attacker-ip", default="192.168.1.214", help="IP origen atacante simulada")
    parser.add_argument("--target-ip", default="192.168.1.10", help="IP víctima en laboratorio")
    parser.add_argument(
        "--use-llm",
        action="store_true",
        help="Usar el servidor LLM activo (Ollama/vLLM/API) en lugar del motor determinista",
    )
    parser.add_argument(
        "--no-reset",
        action="store_true",
        help="Conservar alertas previas de esa misma IP atacante",
    )
    parser.add_argument(
        "--confirm-lab",
        action="store_true",
        help="Confirmación obligatoria para emitir paquetes reales en modo live-probe",
    )
    return parser.parse_args()


if __name__ == "__main__":
    args = _parse_args()
    cfg = load_soc_settings("config/settings.yaml") if Path("config/settings.yaml").is_file() else {}
    db = cfg.get("database", {}).get("db_path", DEFAULT_DB_PATH)

    if args.mode == "live-probe":
        stats = run_live_lab_probe(target_ip=args.target_ip, confirm_lab=args.confirm_lab)
        print(f"[OK] Sondas live-probe completadas en laboratorio: {stats}")
    else:
        res = run_purple_team_replay(
            db_path=db,
            attacker_ip=args.attacker_ip,
            target_ip=args.target_ip,
            auto_triage=True,
            use_llm=args.use_llm,
            reset_previous=not args.no_reset,
        )
        print(
            f"[OK] Simulación Purple Team completada -> "
            f"alertas_inyectadas={res['alerts_injected']} | "
            f"triaje_autonomo={res['alerts_triaged']} | ids={res['alert_ids']}"
        )
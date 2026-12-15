"""Simulador Purple Team de 4 fases sobre tráfico de red sin etiquetas previas."""

from __future__ import annotations

import asyncio
import json
import random
import string
from pathlib import Path
from typing import Any

from src.agents.autonomous_worker import process_pending_alerts
from src.agents.llm_provider import DEFAULT_CONFIG_PATH, load_soc_dependencies
from src.agents.tools import SOCDependencies
from src.db.database import DEFAULT_DB_PATH, init_db, insert_alert
from src.db.models import AlertRecord
from src.ml.detector import AnomalyDetector
from src.ml.rules_engine import combine_hybrid_score, evaluate_rules
from src.sensor.feature_extractor import extract_flow_windows



class _PacketItem:
    def __init__(self, **kwargs: Any) -> None:
        self.__dict__.update(kwargs)
        flags = str(kwargs.get("tcp_flags") or "")
        port = int(kwargs.get("dst_port") or 0)
        dns_q = kwargs.get("dns_query")
        self.is_tcp_syn: bool = "S" in flags and "A" not in flags
        self.is_tcp_ack: bool = "A" in flags
        self.is_dns: bool = port == 53 or bool(dns_q)
        self.dns_qname: str | None = str(dns_q) if dns_q else None
        self.is_dns_query: bool = self.is_dns

    def get(self, key: str, default: Any = None) -> Any:
        return self.__dict__.get(key, default)


def _build_four_phase_packets(attacker_ip: str, target_ip: str) -> list[dict[str, Any]]:
    """Construye paquetes crudos de 4 fases: Reconocimiento, Fuerza Bruta, C2 DNS y Exfiltración."""
    rng = random.Random(42)
    packets: list[_PacketItem] = []
    base_ts = 1700001000.0

    # Fase 1: Escaneo de puertos TCP SYN (Reconocimiento)
    for idx, port in enumerate(range(20, 120)):
        packets.append(
            _PacketItem(
                timestamp= base_ts + idx * 0.02,
                src_ip= attacker_ip,
                dst_ip= target_ip,
                proto= "TCP",
                dst_port= port,
                tcp_flags= "S",
                length= 60,
                dns_query=None,
            )
        )

    # Fase 2: Ráfaga de conexiones hacia puerto de acceso remoto / autenticación
    for idx in range(65):
        packets.append(
            _PacketItem(
                timestamp= base_ts + 12.0 + idx * 0.03,
                src_ip= attacker_ip,
                dst_ip= target_ip,
                proto= "TCP",
                dst_port= 22,
                tcp_flags= "S",
                length= 74,
                dns_query=None,
            )
        )

    # Fase 3: Consultas DNS con subdominios de alta entropía (Canal C2 / DGA)
    alphabet = string.ascii_lowercase + string.digits
    for idx in range(25):
        label = "".join(rng.choices(alphabet, k=28))
        packets.append(
            _PacketItem(
                timestamp= base_ts + 24.0 + idx * 0.1,
                src_ip= attacker_ip,
                dst_ip= "8.8.8.8",
                proto= "UDP",
                dst_port= 53,
                tcp_flags= "",
                length= 110,
                dns_query=f"{label}.c2-tunnel.example.net",
            )
        )

    # Fase 4: Transferencia saliente de volumen elevado (Exfiltración)
    for idx in range(400):
        packets.append(
            _PacketItem(
                timestamp= base_ts + 31.0 + idx * 0.005,
                src_ip= attacker_ip,
                dst_ip= "198.51.100.45",
                proto= "TCP",
                dst_port= 443,
                tcp_flags= "PA",
                length= 1400,
                dns_query=None,
            )
        )

    return packets


def run_purple_team_replay(
    db_path: str = DEFAULT_DB_PATH,
    config_path: str = DEFAULT_CONFIG_PATH,
    attacker_ip: str = "192.168.1.214",
    target_ip: str = "192.168.1.10",
    auto_triage: bool = True,
    use_llm: bool = False,
) -> dict[str, int]:
    """Ejecuta el replay de 4 fases pasando paquetes crudos por el extractor, ML, reglas y triaje."""
    init_db(db_path)
    packets = _build_four_phase_packets(attacker_ip=attacker_ip, target_ip=target_ip)
    windows = extract_flow_windows(packets, window_seconds=10)

    ml_scores = [-0.15] * len(windows)
    if Path(config_path).is_file():
        try:
            detector = AnomalyDetector(config_path=config_path)
            scored = detector.score_windows(windows)
            ml_scores = [s for _, s in scored]
        except Exception:
            pass

    injected = 0
    for win, raw_score in zip(windows, ml_scores):
        matched = evaluate_rules(win)
        hybrid_score = combine_hybrid_score(raw_score, matched)
        if hybrid_score < -0.05 or matched:
            alert = AlertRecord.from_flow_window(win, anomaly_score=hybrid_score)
            payload = json.loads(alert.features_json)
            payload["matched_rules"] = [m.to_dict() for m in matched]
            payload["data_origin"] = "SIMULACIÓN PURPLE TEAM (4 FASES)"
            alert.features_json = json.dumps(payload, ensure_ascii=False)
            insert_alert(alert, db_path=db_path)
            injected += 1

    triaged = 0
    if auto_triage and injected > 0:
        base_deps = (
            load_soc_dependencies(config_path)
            if Path(config_path).is_file()
            else SOCDependencies(db_path=db_path)
        )
        deps = SOCDependencies(
            db_path=db_path,
            known_devices_path=base_deps.known_devices_path,
            whitelist_ips=base_deps.whitelist_ips,
            audit_enabled=base_deps.audit_enabled,
        )
        triaged = asyncio.run(process_pending_alerts(deps=deps, use_llm=use_llm))

    return {"alerts_injected": injected, "alerts_triaged": triaged}




def run_live_lab_probe(
    db_path: str = DEFAULT_DB_PATH,
    config_path: str = DEFAULT_CONFIG_PATH,
    attacker_ip: str = "192.168.1.99",
    target_ip: str = "192.168.1.10",
    auto_triage: bool = False,
    use_llm: bool = False,
    confirm_lab: bool = False,
) -> dict[str, int]:
    """Sonda de laboratorio con guardarra?l expl?cito confirm_lab."""
    if not confirm_lab:
        raise PermissionError("Se requiere confirm_lab=True para ejecutar la sonda de laboratorio.")
    return run_purple_team_replay(
        db_path=db_path,
        config_path=config_path,
        attacker_ip=attacker_ip,
        target_ip=target_ip,
        auto_triage=auto_triage,
        use_llm=use_llm,
    )


if __name__ == "__main__":
    result = run_purple_team_replay()
    print(f"[OK] Purple Team completado: {result}")
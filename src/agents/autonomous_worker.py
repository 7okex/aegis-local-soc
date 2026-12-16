"""Worker autónomo Tier-1/Tier-2 para triaje continuo de alertas NEW."""

from __future__ import annotations

from src.agents.mitigation_architect import (
    format_playbook_for_soar as _fmt_pb,
    generate_adaptive_defense_playbook as _gen_pb,
)

import argparse
import asyncio
import json
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path

import yaml

from src.agents.llm_provider import get_active_provider_name
from src.agents.tools import SOCDependencies
from src.agents.triage_agent import triage_agent
from src.db.database import (
    DEFAULT_DB_PATH,
    fetch_alerts,
    init_db,
    insert_proposed_action,
    update_alert_triage,
)
from src.db.models import ActionProposal


def _load_settings(settings_path: str = "config/settings.yaml") -> dict:
    path = Path(settings_path)
    if not path.exists():
        return {}
    with path.open("r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def _deterministic_triage_fallback(alert: dict) -> tuple[str, str, str, str]:
    """Clasificación determinista de respaldo si el servidor LLM local/remoto está offline."""
    try:
        feats = json.loads(alert.get("features_json") or "{}")
    except json.JSONDecodeError:
        feats = {}

    matched = feats.get("matched_rules") or []
    if matched:
        best = min(matched, key=lambda r: float(r.get("score_penalty", 0.0)))
        sev = str(best.get("severity", "HIGH"))
        mitre = str(best.get("mitre_technique", "T1046 - Network Service Discovery"))
        desc = str(best.get("description", "Firma determinista MITRE activada."))
        act = "BLOCK_IP" if sev in {"HIGH", "CRITICAL"} else "MONITOR_ONLY"
        return sev, mitre, desc, act

    ports = int(feats.get("unique_dst_ports", 0))
    syn_ratio = float(feats.get("syn_ack_ratio", 0.0))
    entropy = float(feats.get("max_dns_entropy", 0.0))
    dns_count = int(feats.get("dns_query_count", 0))
    byte_count = int(feats.get("byte_count", 0))

    if entropy >= 3.6 and dns_count >= 5:
        return (
            "CRITICAL",
            "T1071.004 - Application Layer Protocol: DNS",
            f"Consultas DNS de alta entropía ({entropy:.2f}) compatibles con DGA / C2.",
            "BLOCK_IP",
        )
    if ports >= 15 and syn_ratio >= 3.0:
        return (
            "HIGH",
            "T1046 - Network Service Discovery",
            f"Escaneo TCP SYN hacia {ports} puertos distintos (ratio SYN/ACK={syn_ratio:.2f}).",
            "BLOCK_IP",
        )
    if byte_count >= 500_000:
        return (
            "CRITICAL",
            "T1048 - Exfiltration Over Alternative Protocol",
            f"Transferencia saliente inusual de {byte_count:,} bytes.",
            "BLOCK_IP",
        )
    return (
        "MEDIUM",
        "T1046 - Network Service Discovery",
        f"Desviación estadística detectada por IsolationForest (score={alert['anomaly_score']:.4f}).",
        "MONITOR_ONLY",
    )


async def process_pending_alerts(
    deps: SOCDependencies,
    use_llm: bool | None = None,
) -> int:
    """Procesa todas las alertas NEW, las clasifica y crea propuestas PENDING en proposed_actions."""
    provider = get_active_provider_name()
    should_use_llm = (provider != "heuristic") if use_llm is None else use_llm

    pending = fetch_alerts(db_path=deps.db_path, status="NEW", limit=200)
    processed = 0

    for alert in pending:
        alert_id = int(alert["id"])
        src_ip = str(alert["src_ip"])

        severity = "MEDIUM"
        mitre = "T1046 - Network Service Discovery"
        summary = ""
        action_type = "MONITOR_ONLY"
        rationale = ""

        used_agent = False
        if should_use_llm:
            try:
                prompt = (
                    f"Analiza la alerta ID={alert_id} origen={src_ip} destino={alert.get('dst_ip_sample')} "
                    f"score={alert['anomaly_score']} métricas={alert['features_json']}. "
                    "Verifica primero si es un dispositivo conocido antes de emitir tu veredicto."
                )
                res = await triage_agent.run(prompt, deps=deps)
                verdict = res.output
                severity = verdict.severity
                mitre = verdict.mitre_technique
                summary = verdict.summary
                action_type = (
                    verdict.recommended_action
                    if verdict.recommended_action in {"BLOCK_IP", "RATE_LIMIT", "MONITOR_ONLY"}
                    else "MONITOR_ONLY"
                )
                rationale = verdict.rationale
                used_agent = True
            except Exception:
                used_agent = False

        if not used_agent:
            severity, mitre, summary, action_type = _deterministic_triage_fallback(alert)
            rationale = f"[{mitre}] {summary}"

        update_alert_triage(
            alert_id=alert_id,
            severity=severity,
            mitre_technique=mitre,
            agent_summary=summary,
            status="TRIAGED",
            db_path=deps.db_path,
        )

        if src_ip not in deps.whitelist_ips and action_type in {"BLOCK_IP", "RATE_LIMIT"}:
            conn = sqlite3.connect(deps.db_path, timeout=10.0)
            try:
                existing = conn.execute(
                    "SELECT COUNT(*) FROM proposed_actions WHERE alert_id = ?",
                    (alert_id,),
                ).fetchone()[0]
            finally:
                conn.close()

            if existing == 0:
                try:
                    _feats_dict = json.loads(alert.get("features_json") or "{}")
                except Exception:
                    _feats_dict = {}
                _pb = _gen_pb(
                    src_ip=src_ip,
                    mitre_technique=mitre,
                    features=_feats_dict,
                    db_path=deps.db_path,
                    use_llm=should_use_llm,
                )
                cmd, _arch_rationale = _fmt_pb(_pb)
                rationale = f"{rationale} || {_arch_rationale}" 
                proposal = ActionProposal(
                    alert_id=alert_id,
                    created_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    action_type=action_type,  # type: ignore[arg-type]
                    target_ip=src_ip,
                    command_preview=cmd,
                    rationale=rationale,
                    approval_status="PENDING",
                )
                insert_proposed_action(proposal, db_path=deps.db_path)

        processed += 1

    return processed


def main() -> None:
    parser = argparse.ArgumentParser(description="Worker autónomo Tier-1 de triaje del SOC.")
    parser.add_argument("--run-pending", action="store_true", help="Procesar alertas NEW una vez")
    parser.add_argument("--watch", action="store_true", help="Ejecutar en bucle continuo")
    parser.add_argument("--interval", type=int, default=10, help="Segundos entre ciclos --watch")
    parser.add_argument(
        "--offline-fallback",
        action="store_true",
        help="Forzar clasificación determinista sin llamar al servidor LLM",
    )
    args = parser.parse_args()

    cfg = _load_settings()
    db_path = cfg.get("database", {}).get("db_path", DEFAULT_DB_PATH)
    kd_path = cfg.get("database", {}).get("known_devices_path", "config/known_devices.json")
    wl = tuple(cfg.get("network", {}).get("whitelist_ips", ["127.0.0.1", "8.8.8.8", "1.1.1.1"]))

    init_db(db_path)
    deps = SOCDependencies(db_path=db_path, known_devices_path=kd_path, whitelist_ips=wl)
    use_llm = False if args.offline_fallback else None

    if args.watch:
        print(f"[OK] Worker autónomo iniciado cada {args.interval}s (Ctrl+C para detener)...")
        try:
            while True:
                count = asyncio.run(process_pending_alerts(deps=deps, use_llm=use_llm))
                if count:
                    print(f"[TRIAJE] {count} alerta(s) NEW procesadas.")
                time.sleep(args.interval)
        except KeyboardInterrupt:
            print("\n[OK] Worker autónomo detenido.")
    else:
        count = asyncio.run(process_pending_alerts(deps=deps, use_llm=use_llm))
        print(f"[OK] Triaje completado. Alertas NEW procesadas: {count}")


if __name__ == "__main__":
    main()

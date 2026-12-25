"""Pipeline de triaje autónomo, clasificación determinista, CTI y SOAR D3FEND."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from datetime import datetime, timezone
from typing import Any

from src.db.database import ensure_schema
from src.ui.queries import KNOWN_DEVICES_PATH, _log_audit, load_settings


def enrich_triaged_alerts_with_cti(db_path: str) -> int:
    """Enriquece alertas con reputación CTI local/externa y eleva severidad si hay coincidencia."""
    ensure_schema(db_path)
    try:
        from src.cti.enricher import enrich_ip
    except Exception:
        return 0

    hits = 0
    with sqlite3.connect(db_path, timeout=10.0) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT id, src_ip, severity, agent_summary FROM alerts WHERE UPPER(COALESCE(status, 'NEW')) IN ('NEW', 'TRIAGED')"
        ).fetchall()
        for r in rows:
            summary_txt = str(r["agent_summary"] or "")
            if "[CTI HIT:" in summary_txt:
                continue
            cti = enrich_ip(str(r["src_ip"]), db_path=db_path, allow_external_lookup=True)
            if cti.get("malicious"):
                tag = f"[CTI HIT: {cti.get('source', 'OSINT')} | Score {cti.get('confidence_score', 90)}/100]"
                new_summary = f"{tag} {summary_txt}".strip()
                conn.execute(
                    "UPDATE alerts SET severity = 'CRITICAL', agent_summary = ? WHERE id = ?",
                    (new_summary, int(r["id"])),
                )
                conn.execute(
                    """
                    UPDATE proposed_actions
                    SET rationale = ? || ' ' || COALESCE(rationale, '')
                    WHERE alert_id = ? AND COALESCE(rationale, '') NOT LIKE '[CTI HIT:%'
                    """,
                    (tag, int(r["id"])),
                )
                hits += 1
        conn.commit()
    return hits


def _parse_features_vector(raw_json: Any) -> dict[str, float]:
    """Extrae y normaliza el vector real de 8 características desde features_json."""
    if isinstance(raw_json, dict):
        data = raw_json
    else:
        try:
            data = json.loads(str(raw_json or "{}"))
        except Exception:
            data = {}

    def _pick(*keys: str, default: float = 0.0) -> float:
        for k in keys:
            if k in data and data[k] is not None:
                try:
                    return float(data[k])
                except (TypeError, ValueError):
                    continue
        return default

    return {
        "packet_count": _pick("packet_count", "packets", "packet_rate", "pps"),
        "byte_count": _pick("byte_count", "bytes", "total_bytes"),
        "unique_dst_ips": _pick("unique_dst_ips", "dst_ips"),
        "unique_dst_ports": _pick("unique_dst_ports", "dst_port_count", "unique_ports"),
        "syn_ack_ratio": _pick("syn_ack_ratio", "syn_ratio", "tcp_syn_ratio"),
        "avg_packet_size": _pick("avg_packet_size", "avg_pkt_size", "mean_packet_size"),
        "dns_query_count": _pick("dns_query_count", "dns_queries", "dns_query_ratio"),
        "max_dns_entropy": _pick("max_dns_entropy", "dns_entropy", "avg_dns_entropy"),
    }


def _classify_alert_deterministic(
    feats: dict[str, float],
    score: float,
) -> tuple[str, str, str, str]:
    """Clasificación determinista mapeada a MITRE ATT&CK."""
    pkts = feats.get("packet_count", 0.0)
    bcount = feats.get("byte_count", 0.0)
    ports = feats.get("unique_dst_ports", 0.0)
    syn_r = feats.get("syn_ack_ratio", 0.0)
    dns_ent = feats.get("max_dns_entropy", 0.0)

    if pkts >= 500 and syn_r >= 5.0:
        return (
            "CRITICAL",
            "T1498 - Network Denial of Service",
            f"Tráfico volumétrico SYN flood ({int(pkts)} pkts, ratio SYN/ACK={syn_r:.1f}).",
            "Saturación de tasa de paquetes respecto a la ventana temporal de 10 segundos.",
        )
    if dns_ent >= 3.4:
        return (
            "CRITICAL",
            "T1071.004 - Application Layer Protocol: DNS",
            f"Entropía DNS elevada ({dns_ent:.2f} bits) compatible con túnel C2 / DGA.",
            "Entropía léxica de subdominios anómala frente a línea base corporativa.",
        )
    if ports >= 15 or syn_r >= 3.0:
        return (
            "HIGH",
            "T1046 - Network Service Discovery",
            f"Reconocimiento activo de puertos ({int(ports)} puertos destino, SYN/ACK={syn_r:.1f}).",
            "Ráfaga de paquetes TCP SYN sin completar handshake de 3 vías.",
        )
    if bcount >= 500_000:
        return (
            "HIGH",
            "T1048 - Exfiltration Over Alternative Protocol",
            f"Transferencia saliente anómala ({int(bcount):,} bytes).",
            "Volumen saliente elevado fuera del perfil habitual del activo.",
        )
    sev = "HIGH" if score <= -0.15 else "MEDIUM"
    return (
        sev,
        "T1046 - Network Service Discovery",
        f"Desviación estadística detectada por IsolationForest (score={score:.4f}).",
        "Combinación multivariante anómala en el vector de 8 características.",
    )


def _generate_d3fend_soar_payload(
    src_ip: str,
    mitre_technique: str,
    feats: dict[str, float],
    db_path: str,
    use_llm: bool = False,
) -> tuple[str, str, str]:
    """Genera comando y racional multicapa usando mitigation_architect."""
    try:
        from src.agents.mitigation_architect import (
            format_playbook_for_soar,
            generate_adaptive_defense_playbook,
        )

        pb = generate_adaptive_defense_playbook(
            src_ip=src_ip,
            mitre_technique=mitre_technique,
            features=feats,
            db_path=db_path,
            use_llm=use_llm,
        )
        cmd, rat = format_playbook_for_soar(pb)
        return str(pb.target_cidr), cmd, rat
    except Exception:
        cmd = (
            f'netsh advfirewall firewall add rule name="AEGIS_BLOCK_{src_ip}" '
            f"dir=in action=block remoteip={src_ip} && "
            f"iptables -I INPUT -s {src_ip} -j DROP"
        )
        rat = f"Contención perimetral multicapa para {src_ip} ({mitre_technique})."
        return src_ip, cmd, rat


def run_autonomous_triage_pipeline(db_path: str, use_llm: bool = False) -> dict[str, int]:
    """Ejecuta triaje sobre alertas NEW + enriquecimiento CTI + propuestas SOAR D3FEND."""
    ensure_schema(db_path)
    settings = load_settings()
    whitelist = set(settings.get("network", {}).get("whitelist_ips", ["127.0.0.1", "192.168.1.1"]))

    triage_agent = None
    if use_llm:
        try:
            from src.agents.triage_agent import triage_agent as _ta

            triage_agent = _ta
        except Exception:
            triage_agent = None

    triaged_count = 0
    proposals_created = 0

    with sqlite3.connect(db_path, timeout=10.0) as conn:
        conn.row_factory = sqlite3.Row
        new_alerts = conn.execute(
            "SELECT * FROM alerts WHERE UPPER(COALESCE(status, 'NEW')) = 'NEW' ORDER BY id ASC"
        ).fetchall()

        for row in new_alerts:
            alert = dict(row)
            aid = int(alert["id"])
            src_ip = str(alert.get("src_ip") or "0.0.0.0")
            score = float(alert.get("anomaly_score") or 0.0)
            feats = _parse_features_vector(alert.get("features_json"))

            sev, mitre, summary, rationale = _classify_alert_deterministic(feats, score)

            if triage_agent is not None:
                try:
                    from src.agents.tools import SOCDependencies

                    deps = SOCDependencies(
                        db_path=db_path,
                        known_devices_path=KNOWN_DEVICES_PATH,
                        whitelist_ips=tuple(whitelist),
                    )
                    prompt = (
                        f"Analiza la alerta #{aid} de IP {src_ip} con score={score:.4f} "
                        f"y features={json.dumps(feats)}. Clasifica severidad y técnica MITRE."
                    )
                    res = asyncio.run(triage_agent.run(prompt, deps=deps))
                    out = res.output
                    sev = str(out.severity).upper()
                    mitre = str(out.mitre_technique)
                    summary = str(out.summary)
                    rationale = str(out.rationale)
                except Exception:
                    pass

            conn.execute(
                """
                UPDATE alerts
                SET status = 'TRIAGED', severity = ?, mitre_technique = ?, agent_summary = ?
                WHERE id = ?
                """,
                (sev, mitre, summary, aid),
            )
            triaged_count += 1

            if sev in ("HIGH", "CRITICAL") and src_ip not in whitelist and not src_ip.startswith(("127.", "0.0.0.")):
                exists = conn.execute(
                    "SELECT id FROM proposed_actions WHERE alert_id = ?",
                    (aid,),
                ).fetchone()
                if not exists:
                    target_cidr, cmd_preview, arch_rat = _generate_d3fend_soar_payload(
                        src_ip=src_ip,
                        mitre_technique=mitre,
                        feats=feats,
                        db_path=db_path,
                        use_llm=use_llm,
                    )
                    full_rat = f"{rationale} || {arch_rat}"
                    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                    conn.execute(
                        """
                        INSERT INTO proposed_actions
                            (alert_id, created_at, action_type, target_ip, command_preview, rationale, firewall_command, justification, approval_status)
                        VALUES (?, ?, 'MULTI_LAYER_DEFENSE', ?, ?, ?, ?, ?, 'PENDING')
                        """,
                        (aid, now_iso, target_cidr, cmd_preview, full_rat, cmd_preview, full_rat),
                    )
                    proposals_created += 1

        conn.commit()

    cti_hits = enrich_triaged_alerts_with_cti(db_path)

    _log_audit(
        db_path,
        "AUTONOMOUS_TRIAGE",
        "TRIAGE_BATCH",
        "NEW_ALERTS",
        f"Triadas={triaged_count} | Propuestas SOAR={proposals_created} | CTI Hits={cti_hits}",
    )
    return {
        "triaged": triaged_count,
        "proposals": proposals_created,
        "cti_hits": cti_hits,
    }


def run_stage2_triage(db_path: str, use_llm: bool = False) -> int:
    """Compatibilidad con scripts E2E: ejecuta el triaje y devuelve el total clasificado."""
    res = run_autonomous_triage_pipeline(db_path=db_path, use_llm=use_llm)
    return int(res.get("triaged", 0))


def _upgrade_pending_soar_to_d3fend(db_path: str, use_llm: bool = False) -> int:
    ensure_schema(db_path)
    updated = 0
    with sqlite3.connect(db_path, timeout=10.0) as conn:
        rows = conn.execute(
            """
            SELECT pa.id, pa.target_ip,
                   COALESCE(a.mitre_technique, 'T1046 - Network Service Discovery'),
                   COALESCE(a.features_json, '{}')
            FROM proposed_actions pa
            LEFT JOIN alerts a ON pa.alert_id = a.id
            WHERE UPPER(pa.approval_status) = 'PENDING'
            """
        ).fetchall()
        for pid, tip, mitre, fjson in rows:
            clean_ip = str(tip or "").split("/")[0].strip()
            feats = _parse_features_vector(fjson)
            target_cidr, cmd, rat = _generate_d3fend_soar_payload(
                src_ip=clean_ip,
                mitre_technique=str(mitre),
                feats=feats,
                db_path=db_path,
                use_llm=use_llm,
            )
            conn.execute(
                """
                UPDATE proposed_actions
                SET action_type = 'MULTI_LAYER_DEFENSE',
                    target_ip = ?,
                    command_preview = ?,
                    rationale = ?,
                    firewall_command = ?,
                    justification = ?
                WHERE id = ?
                """,
                (target_cidr, cmd, rat, cmd, rat, int(pid)),
            )
            updated += 1
        conn.commit()
    _log_audit(
        db_path,
        "ARCHITECT_ENGINE",
        "UPGRADE_PLAYBOOKS_D3FEND",
        "ALL_PENDING",
        f"Actualizadas {updated} propuestas PENDING a MITRE D3FEND.",
    )
    return updated

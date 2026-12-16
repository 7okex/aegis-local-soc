"""Consola Operativa Aegis SOC — Interfaz de monitoreo, triaje y contención asistida."""

from __future__ import annotations

import asyncio
import json
import os
import re
import sqlite3
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import altair as alt
import pandas as pd
import streamlit as st
import yaml

from src.db.database import init_db

DEFAULT_DB_PATH = "data/soc.db"
SETTINGS_PATH = "config/settings.yaml"
KNOWN_DEVICES_PATH = "config/known_devices.json"
MODEL_PATH = "data/models/isolation_forest.joblib"


# ---------------------------------------------------------------------------
# 1. Esquema SQLite compatible y utilidades de persistencia
# ---------------------------------------------------------------------------


def ensure_schema(db_path: str | Path = DEFAULT_DB_PATH) -> None:
    """Inicializa y migra de forma idempotente el esquema SQLite del SOC."""
    db_str = str(db_path)
    Path(db_str).parent.mkdir(parents=True, exist_ok=True)

    with sqlite3.connect(db_str, timeout=10.0) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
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
            """
        )

        cols_info = conn.execute("PRAGMA table_info(alerts)").fetchall()
        ts_col = next((c for c in cols_info if c[1] == "timestamp"), None)
        if ts_col is not None and int(ts_col[3]) == 1 and ts_col[4] is None:
            conn.executescript(
                """
                ALTER TABLE alerts RENAME TO _alerts_legacy;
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
                INSERT INTO alerts (id, timestamp, src_ip, dst_ip_sample, anomaly_score, features_json, status, severity, mitre_technique, agent_summary)
                SELECT id, COALESCE(timestamp, ''), src_ip, dst_ip_sample, anomaly_score, features_json, status, severity, mitre_technique, agent_summary
                FROM _alerts_legacy;
                DROP TABLE _alerts_legacy;
                """
            )

        existing_alert_cols = {
            r[1] for r in conn.execute("PRAGMA table_info(alerts)").fetchall()
        }
        for col, col_type in {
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
        }.items():
            if col not in existing_alert_cols:
                conn.execute(f"ALTER TABLE alerts ADD COLUMN {col} {col_type};")

        conn.execute(
            """
            CREATE TRIGGER IF NOT EXISTS trg_alerts_sync_timestamps
            AFTER INSERT ON alerts
            BEGIN
                UPDATE alerts
                SET timestamp = COALESCE(NULLIF(NEW.timestamp, ''), NULLIF(NEW.created_at, ''), NULLIF(NEW.window_start, ''), strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
                    created_at = COALESCE(NULLIF(NEW.created_at, ''), NULLIF(NEW.timestamp, ''), NULLIF(NEW.window_start, ''), strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
                WHERE id = NEW.id;
            END;
            """
        )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS proposed_actions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id INTEGER,
                created_at TEXT NOT NULL DEFAULT '',
                action_type TEXT NOT NULL DEFAULT 'BLOCK_IP',
                target_ip TEXT NOT NULL DEFAULT '0.0.0.0',
                command_preview TEXT NOT NULL DEFAULT '',
                rationale TEXT NOT NULL DEFAULT '',
                approval_status TEXT NOT NULL DEFAULT 'PENDING',
                executed_at TEXT
            );
            """
        )
        existing_act_cols = {
            r[1] for r in conn.execute("PRAGMA table_info(proposed_actions)").fetchall()
        }
        for col, col_type in {
            "command_preview": "TEXT DEFAULT ''",
            "rationale": "TEXT DEFAULT ''",
            "firewall_command": "TEXT DEFAULT ''",
            "justification": "TEXT DEFAULT ''",
            "reviewed_by": "TEXT",
            "reviewed_at": "TEXT",
            "executed_at": "TEXT",
        }.items():
            if col not in existing_act_cols:
                conn.execute(f"ALTER TABLE proposed_actions ADD COLUMN {col} {col_type};")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                actor TEXT NOT NULL,
                event_type TEXT NOT NULL,
                target_ip TEXT,
                details TEXT
            );
            """
        )
        conn.execute(
            """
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
            """
        )
        conn.commit()

    init_db(db_str)


def load_settings() -> dict[str, Any]:
    path = Path(SETTINGS_PATH)
    if path.is_file():
        with path.open("r", encoding="utf-8") as fh:
            return yaml.safe_load(fh) or {}
    return {}


def _log_audit(db_path: str, actor: str, event_type: str, target_ip: str, details: str) -> None:
    ensure_schema(db_path)
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with sqlite3.connect(db_path, timeout=10.0) as conn:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(audit_log)").fetchall()}
        if "event_type" in cols and "target_ip" in cols:
            conn.execute(
                "INSERT INTO audit_log (timestamp, actor, event_type, target_ip, details) VALUES (?, ?, ?, ?, ?)",
                (now_iso, actor, event_type, target_ip, details),
            )
        else:
            conn.execute(
                "INSERT INTO audit_log (timestamp, actor, action, target, details) VALUES (?, ?, ?, ?, ?)",
                (now_iso, actor, event_type, target_ip, details),
            )
        conn.commit()


def fetch_alerts(db_path: str | Path, limit: int = 250) -> list[dict[str, Any]]:
    db_str = str(db_path)
    ensure_schema(db_str)
    with sqlite3.connect(db_str, timeout=10.0) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM alerts ORDER BY id DESC LIMIT ?",
            (int(limit),),
        ).fetchall()
    return [dict(r) for r in rows]


def fetch_proposed_actions(db_path: str | Path, limit: int = 200) -> list[dict[str, Any]]:
    db_str = str(db_path)
    ensure_schema(db_str)
    with sqlite3.connect(db_str, timeout=10.0) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """
            SELECT pa.*, a.src_ip AS alert_src_ip, a.severity AS alert_severity,
                   a.mitre_technique AS alert_mitre, a.anomaly_score AS alert_score,
                   a.features_json AS alert_features_json
            FROM proposed_actions pa
            LEFT JOIN alerts a ON pa.alert_id = a.id
            ORDER BY
                CASE UPPER(pa.approval_status) WHEN 'PENDING' THEN 0 ELSE 1 END,
                pa.id DESC
            LIMIT ?
            """,
            (int(limit),),
        ).fetchall()
    return [dict(r) for r in rows]


def fetch_audit_logs(db_path: str | Path, limit: int = 100) -> list[dict[str, Any]]:
    db_str = str(db_path)
    ensure_schema(db_str)
    with sqlite3.connect(db_str, timeout=10.0) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?",
            (int(limit),),
        ).fetchall()
    return [dict(r) for r in rows]


# ---------------------------------------------------------------------------
# 2. KPIs, Gobernanza SOAR, CTI y Triaje
# ---------------------------------------------------------------------------


def compute_soc_kpis(
    alerts_or_db: list[dict[str, Any]] | str | Path | None = None,
    actions: list[dict[str, Any]] | None = None,
    *,
    db_path: str | Path | None = None,
    alerts: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Calcula KPIs operativos del SOC aceptando ruta SQLite o listas en memoria."""
    target_db = db_path if db_path is not None else (
        alerts_or_db if isinstance(alerts_or_db, (str, Path)) else None
    )
    if target_db is not None:
        alerts_list = fetch_alerts(target_db, limit=5000)
        actions_list = fetch_proposed_actions(target_db, limit=5000) if actions is None else list(actions)
    else:
        alerts_list = list(alerts if alerts is not None else (alerts_or_db or []))
        actions_list = list(actions or [])

    total_alerts = len(alerts_list)
    critical_count = sum(1 for a in alerts_list if str(a.get("severity") or "").upper() == "CRITICAL")
    high_count = sum(1 for a in alerts_list if str(a.get("severity") or "").upper() == "HIGH")
    high_critical = critical_count + high_count

    triaged_alerts = sum(
        1 for a in alerts_list if str(a.get("status") or "").upper() in ("TRIAGED", "RESOLVED")
    )
    resolved_alerts = sum(
        1 for a in alerts_list if str(a.get("status") or "").upper() == "RESOLVED"
    )
    coverage = round((triaged_alerts / total_alerts) * 100.0, 1) if total_alerts else 0.0

    pending_actions = sum(
        1 for p in actions_list if str(p.get("approval_status") or "").upper() == "PENDING"
    )
    executed_actions = sum(
        1 for p in actions_list if str(p.get("approval_status") or "").upper() in ("APPROVED", "EXECUTED")
    )
    rejected_actions = sum(
        1 for p in actions_list if str(p.get("approval_status") or "").upper() == "REJECTED"
    )

    return {
        "total_alerts": total_alerts,
        "high_critical": high_critical,
        "high_critical_alerts": high_critical,
        "critical_count": critical_count,
        "high_count": high_count,
        "triaged_alerts": triaged_alerts,
        "resolved_alerts": resolved_alerts,
        "triage_coverage_pct": coverage,
        "triage_coverage": int(round(coverage)),
        "pending_actions": pending_actions,
        "executed_actions": executed_actions,
        "rejected_actions": rejected_actions,
        "automation_rate": coverage,
    }


def apply_human_decision(
    *args: Any,
    db_path: str | Path | None = None,
    action_id: int | None = None,
    decision: str | bool | None = None,
    analyst: str = "SENIOR_ANALYST",
    mode: str = "SIMULATED",
    **kwargs: Any,
) -> str:
    """Aplica aprobación o rechazo humano sobre una propuesta SOAR."""
    if args:
        if isinstance(args[0], (str, Path)):
            db_path = args[0]
            if len(args) > 1 and action_id is None:
                action_id = int(args[1])
            if len(args) > 2 and decision is None:
                decision = args[2]
        else:
            action_id = int(args[0])
            if len(args) > 1 and decision is None:
                decision = args[1]
            if len(args) > 2 and db_path is None:
                db_path = args[2]

    db_str = str(db_path or DEFAULT_DB_PATH)
    act_id = int(action_id or 0)
    ensure_schema(db_str)

    if isinstance(decision, bool):
        is_approve = decision
    else:
        norm = str(decision or "APPROVE").strip().upper()
        is_approve = norm in ("APPROVE", "APPROVED", "EXECUTE", "EXECUTED", "ACCEPT", "TRUE", "1")

    final_status = "EXECUTED" if is_approve else "REJECTED"
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    target_ip = "UNKNOWN"
    cmd_preview = ""

    with sqlite3.connect(db_str, timeout=10.0) as conn:
        row = conn.execute(
            "SELECT alert_id, target_ip, COALESCE(command_preview, firewall_command, '') FROM proposed_actions WHERE id = ?",
            (act_id,),
        ).fetchone()
        alert_id = None
        if row:
            alert_id = row[0]
            target_ip = str(row[1] or "UNKNOWN")
            cmd_preview = str(row[2] or "")

        conn.execute(
            """
            UPDATE proposed_actions
            SET approval_status = ?, reviewed_by = ?, reviewed_at = ?, executed_at = ?
            WHERE id = ?
            """,
            (final_status, analyst, now_iso, now_iso if is_approve else None, act_id),
        )
        if is_approve and alert_id:
            conn.execute(
                "UPDATE alerts SET status = 'RESOLVED' WHERE id = ?",
                (int(alert_id),),
            )
        conn.commit()

    _log_audit(
        db_str,
        analyst,
        f"SOAR_{final_status}",
        target_ip,
        f"Propuesta #{act_id} -> {final_status} (modo {mode}) | {cmd_preview[:140]}",
    )
    return f"{final_status}: Propuesta #{act_id} sobre {target_ip} firmada ({mode})."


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


# ---------------------------------------------------------------------------
# 3. Extracción del vector de 8 características ML y Motor de Triaje
# ---------------------------------------------------------------------------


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


# ---------------------------------------------------------------------------
# 4. Captura en Vivo con TShark (con decodificación robusta para Windows)
# ---------------------------------------------------------------------------


def _decode_cli_bytes(raw: bytes) -> str:
    if not raw:
        return ""
    for enc in ("utf-8", "cp850", "cp1252"):
        try:
            text = raw.decode(enc)
            if "Ã" in text:
                try:
                    return text.encode("latin-1").decode("utf-8")
                except Exception:
                    pass
            return text
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def _detect_network_interfaces() -> list[tuple[str, str]]:
    """Devuelve lista limpia de (id_tshark, etiqueta_legible) usando tshark -D."""
    try:
        proc = subprocess.run(
            ["tshark", "-D"],
            capture_output=True,
            timeout=6,
            check=False,
        )
        stdout_text = _decode_cli_bytes(proc.stdout or b"")
        interfaces: list[tuple[str, str]] = []
        for raw_line in stdout_text.splitlines():
            line = raw_line.strip()
            m = re.match(r"^(\d+)\.\s+(.+)$", line)
            if m:
                idx, desc = m.group(1), m.group(2)
                paren = re.search(r"\(([^()]+)\)\s*$", desc)
                name = paren.group(1).replace("*", "").strip() if paren else desc[:42]
                interfaces.append((idx, f"{idx}. {name}"))
        if interfaces:
            return interfaces
    except Exception:
        pass
    return [("1", "1. Interfaz por defecto (tshark)")]


def _run_live_tshark_capture(
    db_path: str,
    interface_id: str,
    duration_sec: int = 8,
    windows_count: int = 1,
) -> dict[str, Any]:
    """Captura tráfico real con tshark, extrae 8 features y evalúa IsolationForest."""
    ensure_schema(db_path)
    total_packets = 0
    total_alerts_before = len(fetch_alerts(db_path, limit=5000))

    from src.ml.detector import detect_anomalies_in_pcap

    for _ in range(max(1, int(windows_count))):
        tmp_fd, tmp_pcap = tempfile.mkstemp(prefix="aegis_live_", suffix=".pcap")
        os.close(tmp_fd)
        try:
            cmd = [
                "tshark",
                "-i",
                str(interface_id),
                "-a",
                f"duration:{int(duration_sec)}",
                "-F",
                "pcap",
                "-w",
                tmp_pcap,
            ]
            subprocess.run(cmd, capture_output=True, timeout=int(duration_sec) + 12, check=False)
            if Path(tmp_pcap).is_file() and Path(tmp_pcap).stat().st_size > 24:
                res = detect_anomalies_in_pcap(
                    pcap_path=tmp_pcap,
                    model_path=MODEL_PATH,
                    db_path=db_path,
                )
                if isinstance(res, dict):
                    total_packets += int(res.get("packets_processed", res.get("total_packets", 0)))
        finally:
            try:
                Path(tmp_pcap).unlink(missing_ok=True)
            except Exception:
                pass

    total_alerts_after = len(fetch_alerts(db_path, limit=5000))
    new_alerts = max(0, total_alerts_after - total_alerts_before)
    _log_audit(
        db_path,
        "LIVE_SENSOR_TSHARK",
        "LIVE_CAPTURE_BATCH",
        f"iface:{interface_id}",
        f"Ventanas={windows_count} ({duration_sec}s) | Paquetes={total_packets} | Nuevas alertas={new_alerts}",
    )
    return {
        "packets": total_packets,
        "new_alerts": new_alerts,
        "windows": windows_count,
    }


# ---------------------------------------------------------------------------
# 5. Estilos CSS Sobrios (Jerarquía Humana, Cero Neón, Alto Contraste)
# ---------------------------------------------------------------------------


def _inject_clean_ui_css() -> None:
    st.markdown(
        """
        <style>
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap');

        :root {
            --bg-canvas: #09090B;
            --bg-surface: #111113;
            --bg-elevated: #18181B;
            --border-subtle: rgba(255, 255, 255, 0.08);
            --border-strong: rgba(255, 255, 255, 0.14);
            --accent: #3B82F6;
            --text-primary: #F4F4F5;
            --text-secondary: #A1A1AA;
            --text-muted: #71717A;
        }

        html, body, .stApp,
        p, div, label, input, textarea, button, select,
        table, th, td, h1, h2, h3, h4,
        .stMarkdown, .stMetric, .stDataFrame {
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif !important;
        }

        code, pre, .stCode, .stCodeBlock {
            font-family: 'JetBrains Mono', 'Consolas', monospace !important;
            font-size: 0.82rem !important;
        }

        span[data-testid="stIconMaterial"], .material-symbols-rounded {
            font-family: 'Material Symbols Rounded' !important;
        }

        .stApp {
            background-color: var(--bg-canvas);
            color: var(--text-primary);
        }

        .block-container {
            max-width: 1380px !important;
            padding: 1.75rem 2.25rem 3rem 2.25rem !important;
        }

        section[data-testid="stSidebar"] {
            background-color: #0C0C0E !important;
            border-right: 1px solid var(--border-subtle);
        }

        .soc-header {
            display: flex;
            justify-content: space-between;
            align-items: flex-end;
            padding-bottom: 1.1rem;
            margin-bottom: 1.25rem;
            border-bottom: 1px solid var(--border-subtle);
        }

        .soc-title {
            font-size: 1.45rem;
            font-weight: 600;
            color: var(--text-primary);
            letter-spacing: -0.02em;
            margin: 0;
        }

        .soc-subtitle {
            font-size: 0.85rem;
            color: var(--text-secondary);
            margin: 0.25rem 0 0 0;
        }

        .soc-meta {
            font-family: 'JetBrains Mono', monospace !important;
            font-size: 0.76rem;
            color: var(--text-muted);
            background: var(--bg-surface);
            border: 1px solid var(--border-subtle);
            border-radius: 6px;
            padding: 0.35rem 0.65rem;
        }

        div[data-testid="stMetric"] {
            background-color: var(--bg-surface);
            border: 1px solid var(--border-subtle);
            border-radius: 8px;
            padding: 1rem 1.15rem;
        }

        div[data-testid="stMetricLabel"] {
            color: var(--text-secondary) !important;
            font-size: 0.78rem !important;
            font-weight: 500 !important;
        }

        div[data-testid="stMetricValue"] {
            color: var(--text-primary) !important;
            font-size: 1.65rem !important;
            font-weight: 600 !important;
            font-variant-numeric: tabular-nums;
            letter-spacing: -0.02em;
        }

        .stButton > button {
            border-radius: 6px !important;
            border: 1px solid var(--border-strong) !important;
            background-color: var(--bg-elevated) !important;
            color: var(--text-primary) !important;
            font-size: 0.84rem !important;
            font-weight: 500 !important;
            padding: 0.45rem 0.85rem !important;
            transition: background-color 0.15s ease, border-color 0.15s ease;
        }

        .stButton > button:hover {
            background-color: #27272A !important;
            border-color: rgba(255, 255, 255, 0.24) !important;
        }

        .stButton > button[kind="primary"] {
            background-color: var(--accent) !important;
            border-color: var(--accent) !important;
            color: #FFFFFF !important;
        }

        .stButton > button[kind="primary"]:hover {
            background-color: #2563EB !important;
            border-color: #2563EB !important;
        }

        .stTabs [data-baseweb="tab-list"] {
            gap: 1.25rem;
            border-bottom: 1px solid var(--border-subtle);
            margin-bottom: 1rem;
        }

        .stTabs [data-baseweb="tab"] {
            background: transparent !important;
            border: none !important;
            border-bottom: 2px solid transparent !important;
            padding: 0.55rem 0.15rem !important;
            color: var(--text-secondary) !important;
            font-size: 0.88rem !important;
            font-weight: 500 !important;
        }

        .stTabs [aria-selected="true"] {
            border-bottom: 2px solid var(--accent) !important;
            color: var(--text-primary) !important;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


# ---------------------------------------------------------------------------
# 6. Visualizaciones Altair Limpias
# ---------------------------------------------------------------------------


def _render_mitre_altair_chart(alerts: list[dict[str, Any]]) -> None:
    if not alerts:
        st.info("Sin alertas registradas para proyectar distribución MITRE ATT&CK.")
        return

    rows = []
    for a in alerts:
        tech_raw = str(a.get("mitre_technique") or "Sin clasificar").strip()
        tech_short = tech_raw.split("(")[0].strip()[:42]
        sev = str(a.get("severity") or "NEW").upper()
        rows.append({"Tecnica": tech_short, "Severidad": sev})

    df = pd.DataFrame(rows)
    grouped = df.groupby(["Tecnica", "Severidad"], as_index=False).size().rename(columns={"size": "Alertas"})

    color_scale = alt.Scale(
        domain=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NEW"],
        range=["#EF4444", "#F97316", "#3B82F6", "#10B981", "#52525B"],
    )

    chart = (
        alt.Chart(grouped)
        .mark_bar(cornerRadiusTopRight=3, cornerRadiusBottomRight=3)
        .encode(
            x=alt.X(
                "sum(Alertas):Q",
                title="Alertas",
                axis=alt.Axis(gridColor="#27272A", labelColor="#A1A1AA", titleColor="#A1A1AA", tickMinStep=1),
            ),
            y=alt.Y(
                "Tecnica:N",
                sort="-x",
                title=None,
                axis=alt.Axis(labelColor="#E4E4E7", labelLimit=240),
            ),
            color=alt.Color(
                "Severidad:N",
                scale=color_scale,
                legend=alt.Legend(title="Severidad", orient="bottom", labelColor="#A1A1AA", titleColor="#E4E4E7"),
            ),
            tooltip=["Tecnica", "Severidad", "Alertas"],
        )
        .properties(height=250, background="transparent")
        .configure_view(strokeWidth=0)
    )
    st.altair_chart(chart, use_container_width=True)


def _render_anomaly_timeline_chart(alerts: list[dict[str, Any]]) -> None:
    if not alerts:
        st.info("Sin serie temporal de anomalías disponible.")
        return

    ordered = list(reversed(alerts[:80]))
    rows = []
    for idx, a in enumerate(ordered, 1):
        ts = str(a.get("timestamp") or a.get("created_at") or f"#{idx}")
        short_ts = ts[11:19] if len(ts) >= 19 else f"#{idx}"
        rows.append(
            {
                "Ventana": idx,
                "Hora": short_ts,
                "ID": int(a.get("id") or idx),
                "IP": str(a.get("src_ip") or "N/A"),
                "Score": round(float(a.get("anomaly_score") or 0.0), 4),
                "Severidad": str(a.get("severity") or "NEW").upper(),
            }
        )
    df = pd.DataFrame(rows)

    color_scale = alt.Scale(
        domain=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NEW"],
        range=["#EF4444", "#F97316", "#3B82F6", "#10B981", "#52525B"],
    )

    line = (
        alt.Chart(df)
        .mark_line(color="#71717A", strokeWidth=1.75)
        .encode(
            x=alt.X(
                "Ventana:Q",
                title="Secuencia de ventanas",
                axis=alt.Axis(gridColor="#27272A", labelColor="#A1A1AA", titleColor="#A1A1AA"),
            ),
            y=alt.Y(
                "Score:Q",
                title="Score IsolationForest",
                axis=alt.Axis(gridColor="#27272A", labelColor="#A1A1AA", titleColor="#A1A1AA"),
            ),
        )
    )

    points = (
        alt.Chart(df)
        .mark_circle(size=58, opacity=0.95)
        .encode(
            x="Ventana:Q",
            y="Score:Q",
            color=alt.Color("Severidad:N", scale=color_scale, legend=None),
            tooltip=["ID", "Hora", "IP", "Score", "Severidad"],
        )
    )

    threshold = (
        alt.Chart(pd.DataFrame({"y": [-0.05]}))
        .mark_rule(color="#EF4444", strokeDash=[4, 4], strokeWidth=1.2)
        .encode(y="y:Q")
    )

    layered = (line + points + threshold).properties(height=250, background="transparent").configure_view(strokeWidth=0)
    st.altair_chart(layered, use_container_width=True)


def _render_8_features_chart(raw_features_json: Any) -> None:
    """Renderiza el perfil real de 8 características extraído de features_json."""
    feats = _parse_features_vector(raw_features_json)
    specs = [
        ("Packet Count (10s)", feats["packet_count"], max(250.0, feats["packet_count"])),
        ("Byte Count", feats["byte_count"], max(150000.0, feats["byte_count"])),
        ("Unique Dst IPs", feats["unique_dst_ips"], max(15.0, feats["unique_dst_ips"])),
        ("Unique Dst Ports", feats["unique_dst_ports"], max(30.0, feats["unique_dst_ports"])),
        ("SYN/ACK Ratio", feats["syn_ack_ratio"], max(5.0, feats["syn_ack_ratio"])),
        ("Avg Packet Size (B)", feats["avg_packet_size"], 1500.0),
        ("DNS Query Count", feats["dns_query_count"], max(40.0, feats["dns_query_count"])),
        ("Max DNS Entropy (bits)", feats["max_dns_entropy"], 5.0),
    ]

    chart_rows = []
    for label, val, cap in specs:
        norm_pct = min(100.0, round((val / cap) * 100.0, 1)) if cap > 0 else 0.0
        chart_rows.append(
            {
                "Caracteristica": label,
                "ValorReal": round(val, 4),
                "IntensidadPct": norm_pct,
                "Etiqueta": f"{val:.2f}" if val >= 10 else f"{val:.4f}",
            }
        )

    df = pd.DataFrame(chart_rows)
    bars = (
        alt.Chart(df)
        .mark_bar(cornerRadiusTopRight=3, cornerRadiusBottomRight=3, color="#3B82F6")
        .encode(
            x=alt.X(
                "IntensidadPct:Q",
                scale=alt.Scale(domain=[0, 114]),
                title="Magnitud relativa (%)",
                axis=alt.Axis(gridColor="#27272A", labelColor="#A1A1AA", titleColor="#A1A1AA"),
            ),
            y=alt.Y(
                "Caracteristica:N",
                sort=None,
                title=None,
                axis=alt.Axis(labelColor="#E4E4E7"),
            ),
            tooltip=["Caracteristica", "ValorReal", "IntensidadPct"],
        )
    )
    text = (
        alt.Chart(df)
        .mark_text(align="left", baseline="middle", dx=6, color="#D4D4D8", font="JetBrains Mono")
        .encode(
            x="IntensidadPct:Q",
            y=alt.Y("Caracteristica:N", sort=None),
            text="Etiqueta:N",
        )
    )
    layered = (bars + text).properties(height=270, background="transparent").configure_view(strokeWidth=0)
    st.altair_chart(layered, use_container_width=True)


# ---------------------------------------------------------------------------
# 7. Interfaz Principal Streamlit
# ---------------------------------------------------------------------------


def main() -> None:
    st.set_page_config(
        page_title="Aegis SOC",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    _inject_clean_ui_css()

    settings = load_settings()
    if "db_path" not in st.session_state:
        st.session_state["db_path"] = settings.get("database", {}).get("path", DEFAULT_DB_PATH)
    if "chat_history" not in st.session_state:
        st.session_state["chat_history"] = []

    db_path = st.session_state["db_path"]
    ensure_schema(db_path)

    # -----------------------------------------------------------------------
    # Sidebar Minimalista: Configuración + Acción Principal + Utilidades ocultas
    # -----------------------------------------------------------------------
    with st.sidebar:
        st.markdown("### Aegis SOC")
        st.caption("Detección local y contención asistida")

        workspace_mode = st.selectbox(
            "Base de datos",
            ["Producción (data/soc.db)", "Laboratorio (data/soc_staging.db)"],
        )
        selected_db = (
            "data/soc.db"
            if workspace_mode.startswith("Producción")
            else "data/soc_staging.db"
        )
        if selected_db != db_path:
            st.session_state["db_path"] = selected_db
            db_path = selected_db
            ensure_schema(db_path)
            st.rerun()

        soar_mode = st.radio(
            "Modo de ejecución SOAR",
            ["Simulado (auditoría)", "Activo (firewall)"],
            index=0,
        )
        active_mode_code = "ACTIVE" if soar_mode.startswith("Activo") else "SIMULATED"

        use_ollama = st.checkbox("Usar modelo local Ollama (qwen2.5:7b)", value=False)

        st.divider()

        if st.button("Ejecutar triaje", type="primary", use_container_width=True):
            res = run_autonomous_triage_pipeline(db_path=db_path, use_llm=use_ollama)
            st.toast(f"Triaje completado: {res['triaged']} alertas, {res['proposals']} propuestas.")
            st.rerun()

        with st.expander("Herramientas y simulación", expanded=False):
            if st.button("Simular escenario Purple Team", use_container_width=True):
                try:
                    from scripts.purple_team_sim import run_purple_team_replay

                    sim_res = run_purple_team_replay(
                        db_path=db_path,
                        attacker_ip="192.168.1.214",
                        target_ip="192.168.1.10",
                        auto_triage=True,
                        use_llm=use_ollama,
                    )
                    st.toast(f"Escenario inyectado: {sim_res.get('alerts_injected', 4)} alertas.")
                except Exception as exc:
                    st.error(f"Error en simulación: {exc}")
                st.rerun()

            if st.button("Ejecutar Threat Hunting", use_container_width=True):
                try:
                    from src.agents.hunter_agent import run_proactive_hunt

                    h_res = run_proactive_hunt(db_path=db_path)
                    f_cnt = h_res.get("findings_count", len(h_res.get("findings", [])))
                    esc_cnt = h_res.get("soar_escalations", h_res.get("escalated", 0))
                    st.toast(f"Threat Hunting: {f_cnt} hallazgos, {esc_cnt} escalados.")
                except Exception as exc:
                    st.error(f"Error en Threat Hunting: {exc}")
                st.rerun()

            if st.button("Actualizar inteligencia OSINT", use_container_width=True):
                try:
                    from src.cti.enricher import sync_osint_feeds

                    cti_out = sync_osint_feeds(db_path=db_path)
                    total_iocs = cti_out.get("total_synced", cti_out) if isinstance(cti_out, dict) else cti_out
                    st.toast(f"Indicadores CTI sincronizados: {total_iocs}")
                except Exception as exc:
                    st.error(f"Error CTI: {exc}")

            if st.button("Exportar informe ENS", use_container_width=True):
                try:
                    from scripts.export_incident_report import export_report_to_file

                    rep_path = export_report_to_file(db_path=db_path, output_dir="reports")
                    st.toast(f"Informe guardado en {rep_path}")
                except Exception as exc:
                    st.error(f"Error exportando informe: {exc}")

    # -----------------------------------------------------------------------
    # Cabecera Limpia + 4 KPIs Esenciales
    # -----------------------------------------------------------------------
    alerts = fetch_alerts(db_path, limit=300)
    actions = fetch_proposed_actions(db_path, limit=250)
    kpis = compute_soc_kpis(alerts, actions)

    st.markdown(
        f"""
        <div class="soc-header">
            <div>
                <h1 class="soc-title">Centro de Operaciones de Seguridad</h1>
                <p class="soc-subtitle">Detección de anomalías en red, clasificación MITRE ATT&amp;CK y aprobación humana</p>
            </div>
            <div class="soc-meta">{db_path} · SOAR {active_mode_code}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Alertas totales", kpis["total_alerts"])
    k2.metric("Alta y crítica", kpis["high_critical"], f"{kpis['critical_count']} críticas · {kpis['high_count']} altas")
    k3.metric("Cobertura de triaje", f"{kpis['triage_coverage_pct']}%", f"{kpis['triaged_alerts']} procesadas")
    k4.metric("Pendientes de aprobación", kpis["pending_actions"], f"{kpis['executed_actions']} aplicadas")

    # -----------------------------------------------------------------------
    # 4 Pestañas Enfocadas (Sin emojis ni sobrecarga)
    # -----------------------------------------------------------------------
    tab_overview, tab_soar, tab_forensics, tab_assistant = st.tabs(
        [
            "Resumen y captura",
            f"Contención ({kpis['pending_actions']})",
            "Análisis forense",
            "Copiloto y auditoría",
        ]
    )

    # =======================================================================
    # TAB 1: RESUMEN Y CAPTURA EN VIVO
    # =======================================================================
    with tab_overview:
        with st.expander("Captura de tráfico en vivo (tshark)", expanded=False):
            ifaces = _detect_network_interfaces()
            c_if, c_dur, c_win, c_btn = st.columns([2.4, 1.0, 1.0, 1.4])
            sel_iface_idx = c_if.selectbox(
                "Interfaz de red",
                range(len(ifaces)),
                format_func=lambda i: ifaces[i][1],
            )
            cap_dur = c_dur.number_input("Segundos", min_value=3, max_value=60, value=8, step=1)
            cap_win = c_win.number_input("Ventanas", min_value=1, max_value=10, value=1, step=1)
            c_btn.markdown("<div style='height: 1.7rem;'></div>", unsafe_allow_html=True)

            if c_btn.button("Iniciar captura", type="primary", use_container_width=True):
                chosen_id, chosen_label = ifaces[sel_iface_idx]
                with st.spinner(f"Capturando en {chosen_label}..."):
                    cap_res = _run_live_tshark_capture(
                        db_path=db_path,
                        interface_id=chosen_id,
                        duration_sec=int(cap_dur),
                        windows_count=int(cap_win),
                    )
                    tri_res = run_autonomous_triage_pipeline(db_path=db_path, use_llm=use_ollama)
                st.toast(
                    f"Captura finalizada: {cap_res['packets']} paquetes, {tri_res['triaged']} alertas triadas."
                )
                st.rerun()

        col_c1, col_c2 = st.columns(2, gap="large")
        with col_c1:
            st.markdown("#### Técnicas detectadas (MITRE ATT&CK)")
            _render_mitre_altair_chart(alerts)
        with col_c2:
            st.markdown("#### Evolución del score de anomalía")
            _render_anomaly_timeline_chart(alerts)

        st.markdown("#### Incidencias recientes")
        f_col1, f_col2 = st.columns([1.2, 3.8])
        sev_filter = f_col1.selectbox(
            "Filtrar por severidad",
            ["Todas", "Alta y Crítica", "Crítica", "Alta", "Media"],
            label_visibility="collapsed",
        )

        filtered_alerts = alerts
        if sev_filter == "Alta y Crítica":
            filtered_alerts = [a for a in alerts if str(a.get("severity") or "").upper() in ("HIGH", "CRITICAL")]
        elif sev_filter == "Crítica":
            filtered_alerts = [a for a in alerts if str(a.get("severity") or "").upper() == "CRITICAL"]
        elif sev_filter == "Alta":
            filtered_alerts = [a for a in alerts if str(a.get("severity") or "").upper() == "HIGH"]
        elif sev_filter == "Media":
            filtered_alerts = [a for a in alerts if str(a.get("severity") or "").upper() == "MEDIUM"]

        if filtered_alerts:
            table_rows = []
            for a in filtered_alerts[:60]:
                table_rows.append(
                    {
                        "ID": a.get("id"),
                        "Hora": str(a.get("timestamp") or a.get("created_at") or "")[:19].replace("T", " "),
                        "IP origen": a.get("src_ip"),
                        "Score": round(float(a.get("anomaly_score") or 0.0), 4),
                        "Severidad": str(a.get("severity") or "NEW").upper(),
                        "Estado": str(a.get("status") or "NEW").upper(),
                        "Técnica MITRE": str(a.get("mitre_technique") or "Pendiente")[:44],
                        "Diagnóstico": str(a.get("agent_summary") or "")[:95],
                    }
                )
            st.dataframe(pd.DataFrame(table_rows), use_container_width=True, hide_index=True)
        else:
            st.info("No hay incidencias que coincidan con el filtro seleccionado.")

    # =======================================================================
    # TAB 2: CONTENCIÓN (SOAR) Y PLAYBOOKS MITRE D3FEND
    # =======================================================================
    with tab_soar:
        pending_list = [p for p in actions if str(p.get("approval_status") or "").upper() == "PENDING"]
        history_list = [p for p in actions if str(p.get("approval_status") or "").upper() != "PENDING"]

        head_l, head_r = st.columns([3.0, 1.4])
        head_l.markdown("#### Propuestas pendientes de aprobación")
        if pending_list and head_r.button("Actualizar playbooks a D3FEND", use_container_width=True):
            n_up = _upgrade_pending_soar_to_d3fend(db_path=db_path, use_llm=use_ollama)
            st.toast(f"{n_up} propuestas actualizadas a MITRE D3FEND.")
            st.rerun()

        if not pending_list:
            st.info("No hay acciones de contención pendientes de revisión.")
        else:
            for prop in pending_list:
                pid = int(prop["id"])
                tip = str(prop.get("target_ip") or "N/A")
                atype = str(prop.get("action_type") or "BLOCK_IP")
                cmd = str(prop.get("command_preview") or prop.get("firewall_command") or "")
                rat = str(prop.get("rationale") or prop.get("justification") or "")
                sev_tag = str(prop.get("alert_severity") or "HIGH").upper()

                with st.container(border=True):
                    top_l, top_r = st.columns([3.2, 1.3])
                    top_l.markdown(f"**Propuesta #{pid}** · `{tip}` · {sev_tag}")
                    top_r.caption(f"{atype} · {str(prop.get('created_at') or '')[:16].replace('T', ' ')}")
                    st.write(rat)
                    with st.expander("Ver comandos de mitigación", expanded=False):
                        st.code(cmd, language="bash")

                    b_app, b_rej, _ = st.columns([1.1, 1.1, 3.2])
                    if b_app.button("Aprobar y aplicar", key=f"app_{pid}", type="primary", use_container_width=True):
                        msg = apply_human_decision(db_path, pid, "EXECUTED", mode=active_mode_code)
                        st.toast(msg)
                        st.rerun()
                    if b_rej.button("Rechazar", key=f"rej_{pid}", use_container_width=True):
                        msg = apply_human_decision(db_path, pid, "REJECTED", mode=active_mode_code)
                        st.toast(msg)
                        st.rerun()

        with st.expander("Simulador de arquitectura defensiva (MITRE D3FEND)", expanded=False):
            if alerts:
                labels = [
                    f"#{a['id']} · {a.get('src_ip')} · {str(a.get('severity') or 'NEW').upper()} · {a.get('mitre_technique') or 'Sin clasificar'}"
                    for a in alerts[:30]
                ]
                sel_a_idx = st.selectbox(
                    "Incidente base",
                    range(len(labels)),
                    format_func=lambda i: labels[i],
                )
                chosen_alert = alerts[sel_a_idx]
                chosen_feats = _parse_features_vector(chosen_alert.get("features_json"))
                try:
                    from src.agents.mitigation_architect import generate_adaptive_defense_playbook

                    pb = generate_adaptive_defense_playbook(
                        src_ip=str(chosen_alert.get("src_ip") or "0.0.0.0"),
                        mitre_technique=str(chosen_alert.get("mitre_technique") or "T1046 - Network Service Discovery"),
                        features=chosen_feats,
                        db_path=db_path,
                        use_llm=use_ollama,
                    )
                    m1, m2, m3 = st.columns(3)
                    m1.metric("Vector", pb.attack_vector)
                    m2.metric("Contramedida D3FEND", pb.mitre_d3fend.split("(")[0].strip())
                    m3.metric("Alcance", f"{pb.scope} ({pb.target_cidr})")
                    st.caption(pb.system_vulnerability)
                    col_fw, col_kern = st.columns(2)
                    with col_fw:
                        st.markdown("**Reglas perimetrales**")
                        st.code("\n".join(pb.firewall_rules), language="bash")
                    with col_kern:
                        st.markdown("**Endurecimiento del sistema**")
                        st.code("\n".join(pb.kernel_hardening), language="bash")
                except Exception as exc:
                    st.info(f"Simulador no disponible: {exc}")

        if history_list:
            with st.expander(f"Historial de decisiones ({len(history_list)})", expanded=False):
                hist_df = pd.DataFrame(
                    [
                        {
                            "ID": p.get("id"),
                            "Estado": p.get("approval_status"),
                            "Objetivo": p.get("target_ip"),
                            "Tipo": p.get("action_type"),
                            "Fecha": str(p.get("executed_at") or p.get("created_at") or "-")[:19].replace("T", " "),
                            "Comando": str(p.get("command_preview") or p.get("firewall_command") or "")[:85],
                        }
                        for p in history_list[:50]
                    ]
                )
                st.dataframe(hist_df, use_container_width=True, hide_index=True)

    # =======================================================================
    # TAB 3: ANÁLISIS FORENSE (VECTOR DE 8 CARACTERÍSTICAS ML)
    # =======================================================================
    with tab_forensics:
        st.markdown("#### Descomposición del vector de telemetría (8 características)")
        if not alerts:
            st.info("No hay alertas disponibles para inspeccionar.")
        else:
            opt_labels = [
                f"Alerta #{a['id']} · {a.get('src_ip')} · Score {float(a.get('anomaly_score') or 0.0):.4f} · {a.get('severity') or 'NEW'}"
                for a in alerts[:50]
            ]
            chosen_idx = st.selectbox(
                "Seleccionar alerta",
                range(len(opt_labels)),
                format_func=lambda i: opt_labels[i],
            )
            inspected = alerts[chosen_idx]
            parsed_vec = _parse_features_vector(inspected.get("features_json"))

            col_v1, col_v2 = st.columns([1.45, 1.0], gap="large")
            with col_v1:
                _render_8_features_chart(inspected.get("features_json"))
            with col_v2:
                vec_df = pd.DataFrame(
                    [{"Característica": k, "Valor": round(v, 4)} for k, v in parsed_vec.items()]
                )
                st.dataframe(vec_df, use_container_width=True, hide_index=True)
                st.caption(inspected.get("agent_summary") or "Pendiente de triaje.")

    # =======================================================================
    # TAB 4: COPILOTO Y AUDITORÍA ENS
    # =======================================================================
    with tab_assistant:
        st.markdown("#### Consulta al copiloto SOC")
        for msg in st.session_state["chat_history"]:
            with st.chat_message(msg["role"]):
                st.markdown(msg["content"])

        user_prompt = st.chat_input("Pregunta sobre alertas activas, IPs sospechosas o estado de contención...")
        if user_prompt:
            st.session_state["chat_history"].append({"role": "user", "content": user_prompt})
            with st.chat_message("user"):
                st.markdown(user_prompt)

            with st.chat_message("assistant"):
                with st.spinner("Analizando telemetría..."):
                    reply_text = ""
                    try:
                        from src.agents.assistant_agent import assistant_agent
                        from src.agents.tools import SOCDependencies

                        settings_wl = tuple(
                            load_settings().get("network", {}).get("whitelist_ips", ["127.0.0.1"])
                        )
                        deps = SOCDependencies(
                            db_path=db_path,
                            known_devices_path=KNOWN_DEVICES_PATH,
                            whitelist_ips=settings_wl,
                        )
                        res = asyncio.run(assistant_agent.run(user_prompt, deps=deps))
                        reply_text = str(res.output)
                    except Exception:
                        top_crit = [
                            a for a in alerts if str(a.get("severity") or "").upper() in ("HIGH", "CRITICAL")
                        ][:5]
                        lines = [
                            f"Resumen actual en `{db_path}`: **{kpis['total_alerts']}** alertas totales, "
                            f"**{kpis['high_critical']}** de severidad Alta/Crítica y "
                            f"**{kpis['pending_actions']}** acciones pendientes.",
                            "",
                        ]
                        for a in top_crit:
                            lines.append(
                                f"- **Alerta #{a['id']}** (`{a.get('src_ip')}`) · {a.get('severity')} · {a.get('mitre_technique')}"
                            )
                        if not top_crit:
                            lines.append("- No hay incidencias de severidad Alta o Crítica activas.")
                        reply_text = "\n".join(lines)

                    st.markdown(reply_text)
                    st.session_state["chat_history"].append({"role": "assistant", "content": reply_text})

        st.divider()
        with st.expander("Registro de auditoría (ENS)", expanded=False):
            logs = fetch_audit_logs(db_path, limit=120)
            if logs:
                st.dataframe(pd.DataFrame(logs), use_container_width=True, hide_index=True)
            else:
                st.info("Sin eventos registrados en audit_log.")


if __name__ == "__main__":
    main()

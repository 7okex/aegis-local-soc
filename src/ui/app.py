from __future__ import annotations

import asyncio
from dataclasses import fields, is_dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import inspect
import json
from pathlib import Path
import secrets
import sqlite3
from src.agents.hunter_agent import run_proactive_hunt
from src.cti.enricher import enrich_ip, sync_osint_feeds
from typing import Any
import urllib.request

import altair as alt
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
import streamlit as st

st.set_page_config(
    page_title="AEGIS LOCAL SOC // NEURAL DEFENSE GRID",
    page_icon="◈",
    layout="wide",
    initial_sidebar_state="expanded",
)

RBAC_FILE = Path("config/rbac_users.json")
DEFAULT_DBS = {
    "Sede Central (data/soc.db)": "data/soc.db",
    "Laboratorio Purple Team (data/purple_team.db)": "data/purple_team.db",
}


# ---------------------------------------------------------------------------
# 1. PERSISTENCIA SQLITE (WAL) Y CONTRATOS
# ---------------------------------------------------------------------------
def _sync_table_columns(conn: sqlite3.Connection, table: str, required_cols: dict[str, str]) -> None:
    existing = {row[1] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    for col_name, col_def in required_cols.items():
        if col_name not in existing:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {col_name} {col_def};")


def ensure_schema(db_path: str) -> None:
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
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
                alert_id INTEGER NOT NULL,
                created_at TEXT NOT NULL DEFAULT '',
                action_type TEXT NOT NULL DEFAULT 'BLOCK_IP',
                target_ip TEXT NOT NULL DEFAULT '0.0.0.0',
                command_preview TEXT NOT NULL DEFAULT '',
                rationale TEXT NOT NULL DEFAULT '',
                approval_status TEXT NOT NULL DEFAULT 'PENDING',
                reviewed_by TEXT,
                reviewed_at TEXT
            );
            """
        )
        _sync_table_columns(
            conn,
            "alerts",
            {
                "created_at": "TEXT DEFAULT ''",
                "window_start": "TEXT DEFAULT ''",
                "window_end": "TEXT DEFAULT ''",
                "src_ip": "TEXT DEFAULT '0.0.0.0'",
                "dst_ip_sample": "TEXT",
                "anomaly_score": "REAL DEFAULT 0.0",
                "features_json": "TEXT DEFAULT '{}'",
                "status": "TEXT DEFAULT 'NEW'",
                "severity": "TEXT",
                "mitre_technique": "TEXT",
                "agent_summary": "TEXT",
            },
        )
        _sync_table_columns(
            conn,
            "proposed_actions",
            {
                "alert_id": "INTEGER DEFAULT 0",
                "created_at": "TEXT DEFAULT ''",
                "action_type": "TEXT DEFAULT 'BLOCK_IP'",
                "target_ip": "TEXT DEFAULT '0.0.0.0'",
                "command_preview": "TEXT DEFAULT ''",
                "rationale": "TEXT DEFAULT ''",
                "approval_status": "TEXT DEFAULT 'PENDING'",
                "reviewed_by": "TEXT",
                "reviewed_at": "TEXT",
            },
        )
        conn.commit()


def _insert_row_adaptive(conn: sqlite3.Connection, table: str, payload: dict[str, Any]) -> int:
    cols_info = conn.execute(f"PRAGMA table_info({table})").fetchall()
    row_data: dict[str, Any] = {}
    fallback_ts = str(payload.get("created_at") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    for _, col_name, col_type, notnull, dflt_val, pk in cols_info:
        if pk:
            continue
        if col_name in payload:
            row_data[col_name] = payload[col_name]
        elif notnull and dflt_val is None:
            ctype = (col_type or "").upper()
            if "INT" in ctype or "REAL" in ctype or "NUM" in ctype:
                row_data[col_name] = 0
            elif "TIME" in col_name.lower() or "DATE" in col_name.lower():
                row_data[col_name] = fallback_ts
            else:
                row_data[col_name] = ""
    cols_sql = ", ".join(row_data.keys())
    placeholders = ", ".join("?" for _ in row_data)
    cur = conn.execute(f"INSERT INTO {table} ({cols_sql}) VALUES ({placeholders})", tuple(row_data.values()))
    return int(cur.lastrowid)


def load_alerts(db_path: str) -> list[dict[str, Any]]:
    ensure_schema(db_path)
    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM alerts ORDER BY id DESC").fetchall()
        return [dict(r) for r in rows]


def load_actions(db_path: str) -> list[dict[str, Any]]:
    ensure_schema(db_path)
    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM proposed_actions ORDER BY id DESC").fetchall()
        return [dict(r) for r in rows]


def log_telemetry(msg: str) -> None:
    logs = st.session_state.setdefault("telemetry_logs", [])
    ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
    logs.insert(0, f"[{ts} UTC] {msg}")
    del logs[25:]


# ---------------------------------------------------------------------------
# 2. SEGURIDAD RBAC (PBKDF2-HMAC-SHA256 SIN CREDENCIALES POR DEFECTO)
# ---------------------------------------------------------------------------
def hash_password(password: str, salt_hex: str | None = None) -> tuple[str, str]:
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120_000)
    return salt.hex(), digest.hex()


def verify_password(password: str, salt_hex: str, expected_hex: str) -> bool:
    _, actual_hex = hash_password(password, salt_hex)
    return hmac.compare_digest(actual_hex, expected_hex)


def load_rbac_users() -> dict[str, dict[str, str]]:
    if not RBAC_FILE.is_file():
        return {}
    try:
        data = json.loads(RBAC_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_rbac_user(username: str, full_name: str, role: str, password: str) -> None:
    RBAC_FILE.parent.mkdir(parents=True, exist_ok=True)
    users = load_rbac_users()
    salt_hex, hash_hex = hash_password(password)
    users[username.strip().lower()] = {
        "username": username.strip().lower(),
        "full_name": full_name.strip(),
        "role": role,
        "salt": salt_hex,
        "password_hash": hash_hex,
    }
    RBAC_FILE.write_text(json.dumps(users, indent=2, ensure_ascii=False), encoding="utf-8")


# ---------------------------------------------------------------------------
# 3. SALUD OLLAMA Y CONSTRUCCIÓN DE DEPENDENCIAS AGÉNTICAS
# ---------------------------------------------------------------------------
def check_ollama_online() -> tuple[bool, list[str]]:
    try:
        req = urllib.request.Request("http://127.0.0.1:11434/api/tags", method="GET")
        with urllib.request.urlopen(req, timeout=1.2) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
            models = [m.get("name", "") for m in payload.get("models", [])]
            return True, models
    except Exception:
        return False, []


def build_agent_deps(db_path: str) -> Any:
    try:
        from src.agents import tools as tools_mod

        deps_cls = getattr(tools_mod, "AgentDeps", None)
        if deps_cls is None:
            return {"db_path": db_path}
        kwargs: dict[str, Any] = {}
        if is_dataclass(deps_cls):
            for f in fields(deps_cls):
                if f.name == "db_path":
                    kwargs["db_path"] = db_path
                elif f.name == "known_devices_path":
                    kwargs["known_devices_path"] = (
                        "config/known_devices.json"
                        if Path("config/known_devices.json").is_file()
                        else "config/known_devices.example.json"
                    )
                elif f.name == "settings_path":
                    kwargs["settings_path"] = "config/settings.yaml"
        else:
            sig = inspect.signature(deps_cls)
            if "db_path" in sig.parameters:
                kwargs["db_path"] = db_path
        return deps_cls(**kwargs)
    except Exception:
        return {"db_path": db_path}


# ---------------------------------------------------------------------------
# 4. PIPELINE OPERATIVO EN VIVO (ETAPA 1 ML + ETAPA 2 AGENTES + KILL CHAIN)
# ---------------------------------------------------------------------------
def run_stage1_ml_pcap(db_path: str) -> int:
    ensure_schema(db_path)
    from scripts.generate_demo_pcap import build_demo_pcap
    from src.sensor import pcap_reader
    from src.sensor.feature_extractor import extract_flow_windows

    pcap_file = Path("data/sample_pcaps/demo_mixed.pcap")
    if not pcap_file.is_file():
        pcap_file = Path(build_demo_pcap(str(pcap_file)))

    reader_fn = None
    for fn_name in ("load_pcap_packets", "read_pcap", "parse_pcap", "ingest_pcap_file"):
        if hasattr(pcap_reader, fn_name):
            reader_fn = getattr(pcap_reader, fn_name)
            break

    if reader_fn is not None:
        packets = reader_fn(str(pcap_file))
    else:
        from scapy.all import DNS, DNSQR, IP, TCP, UDP, rdpcap

        raw_pkts = rdpcap(str(pcap_file))
        packets = []
        for pkt in raw_pkts:
            if IP in pkt:
                proto = "TCP" if TCP in pkt else ("UDP" if UDP in pkt else "OTHER")
                sport = int(pkt[TCP].sport) if TCP in pkt else (int(pkt[UDP].sport) if UDP in pkt else 0)
                dport = int(pkt[TCP].dport) if TCP in pkt else (int(pkt[UDP].dport) if UDP in pkt else 0)
                flags = str(pkt[TCP].flags) if TCP in pkt else ""
                dns_q = None
                if DNS in pkt and DNSQR in pkt and pkt[DNSQR].qname:
                    dns_q = pkt[DNSQR].qname.decode("utf-8", errors="ignore").rstrip(".")
                packets.append(
                    {
                        "timestamp": float(pkt.time),
                        "src_ip": str(pkt[IP].src),
                        "dst_ip": str(pkt[IP].dst),
                        "protocol": proto,
                        "src_port": sport,
                        "dst_port": dport,
                        "tcp_flags": flags,
                        "length": len(pkt),
                        "dns_query": dns_q,
                    }
                )

    windows = extract_flow_windows(packets, window_seconds=10)
    if not windows:
        log_telemetry("STAGE_1_ML // Sin ventanas extraidas del PCAP.")
        return 0

    feature_keys = [
        "packet_count",
        "byte_count",
        "unique_dst_ips",
        "unique_dst_ports",
        "syn_ack_ratio",
        "avg_packet_size",
        "dns_query_count",
        "max_dns_entropy",
    ]

    rows_mat = []
    win_dicts = []
    for w in windows:
        wd = w.model_dump() if hasattr(w, "model_dump") else dict(w)
        win_dicts.append(wd)
        rows_mat.append([float(wd.get(k, 0.0)) for k in feature_keys])

    X = np.array(rows_mat, dtype=float)
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)
    clf = IsolationForest(n_estimators=100, contamination=0.25, random_state=42)
    clf.fit(X_scaled)
    scores = clf.decision_function(X_scaled)
    preds = clf.predict(X_scaled)

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    inserted = 0
    with sqlite3.connect(db_path) as conn:
        for wd, sc, pr in zip(win_dicts, scores, preds):
            is_anom = (pr == -1) or (sc < -0.05) or (wd.get("syn_ack_ratio", 0) > 5.0) or (wd.get("max_dns_entropy", 0) > 3.8)
            if is_anom:
                feat_payload = {k: wd.get(k, 0) for k in feature_keys}
                _insert_row_adaptive(
                    conn,
                    "alerts",
                    {
                        "created_at": now_iso,
                        "window_start": str(wd.get("window_start", now_iso)),
                        "window_end": str(wd.get("window_end", now_iso)),
                        "src_ip": str(wd.get("src_ip", "0.0.0.0")),
                        "dst_ip_sample": str(wd.get("dst_ip_sample", "192.168.1.1")),
                        "anomaly_score": round(float(sc), 4),
                        "features_json": json.dumps(feat_payload),
                        "status": "NEW",
                    },
                )
                inserted += 1
                log_telemetry(
                    f"STAGE_1_ML // ANOMALIA DETECTADA src={wd.get('src_ip')} score={sc:.4f} ports={wd.get('unique_dst_ports')} entropy={wd.get('max_dns_entropy')}"
                )
        conn.commit()
    return inserted


def _deterministic_triage(alert: dict[str, Any]) -> tuple[str, str, str, str, str]:
    feats = json.loads(alert.get("features_json") or "{}")
    ports = float(feats.get("unique_dst_ports", 0))
    syn_r = float(feats.get("syn_ack_ratio", 0))
    entropy = float(feats.get("max_dns_entropy", 0))
    b_cnt = float(feats.get("byte_count", 0))

    if entropy > 3.8:
        return (
            "CRITICAL",
            "T1071.004 - Application Layer Protocol: DNS",
            f"[Motor Determinista] Posible DGA/DNS Tunneling: entropía máxima={entropy:.2f} en {int(feats.get('dns_query_count', 0))} consultas DNS.",
            "BLOCK_IP",
            f"Contención preventiva recomendada por entropía DNS anómala ({entropy:.2f} bits).",
        )
    if ports >= 15 or syn_r > 5.0:
        return (
            "HIGH",
            "T1046 - Network Service Discovery",
            f"[Motor Determinista] Escaneo SYN detectado: {int(ports)} puertos destino con ratio SYN/ACK={syn_r:.2f}.",
            "BLOCK_IP",
            f"Bloqueo preventivo ante barrido vertical de {int(ports)} puertos.",
        )
    if b_cnt > 500_000:
        return (
            "CRITICAL",
            "T1048 - Exfiltration Over Alternative Protocol",
            f"[Motor Determinista] Transferencia saliente atípica de {int(b_cnt)} bytes en ventana de 10s.",
            "BLOCK_IP",
            "Posible exfiltración de datos detectada por volumen anómalo.",
        )
    return (
        "MEDIUM",
        "T1110 - Brute Force",
        f"[Motor Determinista] Ráfaga repetitiva de conexiones ({int(feats.get('packet_count', 0))} paquetes) sobre puertos de servicio.",
        "BLOCK_IP",
        "Actividad de autenticación repetitiva fuera de línea base.",
    )


def run_stage2_triage(db_path: str, use_llm: bool) -> int:
    ensure_schema(db_path)
    alerts = [a for a in load_alerts(db_path) if a.get("status") == "NEW"]
    if not alerts:
        log_telemetry("STAGE_2_AGENTS // No hay alertas pendientes en estado NEW.")
        enrich_triaged_alerts_with_cti(db_path)
        return 0

    triage_agent = None
    deps = None
    if use_llm:
        try:
            from src.agents.triage_agent import triage_agent as _ta

            triage_agent = _ta
            deps = build_agent_deps(db_path)
        except Exception:
            triage_agent = None

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    processed = 0

    with sqlite3.connect(db_path) as conn:
        for alert in alerts:
            sev, mitre, summary, action_rec, rationale = _deterministic_triage(alert)
            if triage_agent is not None:
                try:
                    prompt_msg = (
                        f"Analiza la alerta #{alert['id']} de IP origen {alert['src_ip']} hacia {alert.get('dst_ip_sample')}. "
                        f"Score IsolationForest: {alert['anomaly_score']}. Métricas (10s): {alert['features_json']}. "
                        "Usa tus herramientas para comprobar si el dispositivo es conocido y clasifica severidad, técnica MITRE ATT&CK y acción."
                    )
                    res = asyncio.run(triage_agent.run(prompt_msg, deps=deps))
                    out = res.output
                    sev = str(out.severity).upper()
                    mitre = str(out.mitre_technique)
                    summary = f"[Ollama LLM] {out.summary}"
                    action_rec = str(out.recommended_action).upper()
                    rationale = f"[Ollama LLM] {out.rationale}"
                    log_telemetry(f"OLLAMA_TRIAGE // alert_id={alert['id']} -> {sev} | {mitre} | rec={action_rec}")
                except Exception as exc:
                    log_telemetry(f"OLLAMA_FALLBACK // alert_id={alert['id']} ({exc.__class__.__name__}) -> Clasificador determinista")
            else:
                log_telemetry(f"DETERMINISTIC_TRIAGE // alert_id={alert['id']} -> {sev} | {mitre}")

            conn.execute(
                """
                UPDATE alerts
                SET status = 'TRIAGED', severity = ?, mitre_technique = ?, agent_summary = ?
                WHERE id = ?
                """,
                (sev, mitre, summary, int(alert["id"])),
            )
            if action_rec in ("BLOCK_IP", "RATE_LIMIT") or sev in ("HIGH", "CRITICAL"):
                _insert_row_adaptive(
                    conn,
                    "proposed_actions",
                    {
                        "alert_id": int(alert["id"]),
                        "created_at": now_iso,
                        "action_type": "BLOCK_IP",
                        "target_ip": str(alert["src_ip"]),
                        "command_preview": f"netsh advfirewall firewall add rule name=\"AEGIS_BLOCK_{alert['src_ip']}\" dir=in action=block remoteip={alert['src_ip']}",
                        "rationale": rationale,
                        "approval_status": "PENDING",
                    },
                )
            processed += 1
        conn.commit()
    return processed


def simulate_kill_chain_4phases(db_path: str) -> None:
    ensure_schema(db_path)
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    attacker_ip = "192.168.1.214"
    phases = [
        (
            "HIGH",
            "T1046 - Network Service Discovery",
            -0.18,
            {
                "packet_count": 210,
                "byte_count": 12600,
                "unique_dst_ips": 1,
                "unique_dst_ports": 100,
                "syn_ack_ratio": 100.0,
                "avg_packet_size": 60.0,
                "dns_query_count": 1,
                "max_dns_entropy": 1.8,
            },
            "Escaneo SYN detectado: 100 puertos destino con ratio SYN/ACK=100.00.",
        ),
        (
            "HIGH",
            "T1110 - Brute Force",
            -0.16,
            {
                "packet_count": 340,
                "byte_count": 28900,
                "unique_dst_ips": 1,
                "unique_dst_ports": 2,
                "syn_ack_ratio": 12.5,
                "avg_packet_size": 85.0,
                "dns_query_count": 0,
                "max_dns_entropy": 0.0,
            },
            "Fuerza bruta SSH/SMB detectada: 340 intentos concentrados en puertos 22 y 445.",
        ),
        (
            "CRITICAL",
            "T1071.004 - Application Layer Protocol: DNS",
            -0.21,
            {
                "packet_count": 65,
                "byte_count": 9400,
                "unique_dst_ips": 1,
                "unique_dst_ports": 1,
                "syn_ack_ratio": 0.0,
                "avg_packet_size": 144.0,
                "dns_query_count": 25,
                "max_dns_entropy": 4.38,
            },
            "Posible DGA/DNS Tunneling: entropía máxima=4.38 en 25 consultas DNS.",
        ),
        (
            "CRITICAL",
            "T1048 - Exfiltration Over Alternative Protocol",
            -0.24,
            {
                "packet_count": 920,
                "byte_count": 1280000,
                "unique_dst_ips": 1,
                "unique_dst_ports": 1,
                "syn_ack_ratio": 0.2,
                "avg_packet_size": 1391.0,
                "dns_query_count": 2,
                "max_dns_entropy": 2.1,
            },
            "Exfiltración saliente detectada: 1.28 MB transmitidos hacia host externo sospechoso.",
        ),
    ]

    with sqlite3.connect(db_path) as conn:
        last_alert_id = 1
        for sev, mitre, score, feats, summary in phases:
            last_alert_id = _insert_row_adaptive(
                conn,
                "alerts",
                {
                    "created_at": now_iso,
                    "window_start": now_iso,
                    "window_end": now_iso,
                    "src_ip": attacker_ip,
                    "dst_ip_sample": "192.168.1.10",
                    "anomaly_score": score,
                    "features_json": json.dumps(feats),
                    "status": "TRIAGED",
                    "severity": sev,
                    "mitre_technique": mitre,
                    "agent_summary": summary,
                },
            )

        _insert_row_adaptive(
            conn,
            "proposed_actions",
            {
                "alert_id": last_alert_id,
                "created_at": now_iso,
                "action_type": "BLOCK_IP",
                "target_ip": attacker_ip,
                "command_preview": f"netsh advfirewall firewall add rule name=\"AEGIS_BLOCK_{attacker_ip}\" dir=in action=block remoteip={attacker_ip}",
                "rationale": "Cadena completa de 4 fases MITRE ATT&CK confirmada sobre 192.168.1.214. Se requiere aislamiento inmediato.",
                "approval_status": "PENDING",
            },
        )
        conn.commit()
    log_telemetry(f"PURPLE_TEAM_SIM // Kill Chain de 4 fases inyectada para {attacker_ip}")


def reset_demo_db(db_path: str) -> None:
    ensure_schema(db_path)
    with sqlite3.connect(db_path) as conn:
        conn.execute("DELETE FROM proposed_actions;")
        conn.execute("DELETE FROM alerts;")
        conn.commit()
    st.session_state["telemetry_logs"] = []
    log_telemetry("SYSTEM_RESET // Tablas alerts y proposed_actions limpiadas.")


# ---------------------------------------------------------------------------
# 5. MOTOR DE DISEÑO CYBERPUNK TACTICAL HUD (AZUL OSCURO + ESMERALDA / MODO CLARO)
# ---------------------------------------------------------------------------
def inject_tactical_theme(is_dark: bool) -> None:
    if is_dark:
        st.markdown(
            """
            <style>
            @import url('https://fonts.googleapis.com/css2?family=Chakra+Petch:wght@500;600;700&family=JetBrains+Mono:wght@400;500;600;700&display=swap');

            html, body, [class*="css"], .stApp, section[data-testid="stSidebar"] * {
                font-family: 'Chakra Petch', sans-serif !important;
            }
            section[data-testid="stSidebar"] p,
            section[data-testid="stSidebar"] label,
            section[data-testid="stSidebar"] span,
            section[data-testid="stSidebar"] small {
                font-family: 'Chakra Petch', sans-serif !important;
                letter-spacing: 0.03em !important;
            }
            header[data-testid="stHeader"] {
                background: transparent !important;
            }
            .stApp {
                background-color: #03060C !important;
                background-image:
                    radial-gradient(ellipse at 12% 8%, rgba(0, 140, 255, 0.22) 0%, transparent 45%),
                    radial-gradient(ellipse at 88% 15%, rgba(0, 255, 156, 0.14) 0%, transparent 42%),
                    radial-gradient(ellipse at 50% 95%, rgba(6, 85, 127, 0.24) 0%, transparent 50%),
                    radial-gradient(rgba(0, 255, 156, 0.13) 1px, transparent 1px) !important;
                background-size: 100% 100%, 100% 100%, 100% 100%, 16px 16px !important;
                color: #E2E8F0 !important;
            }
            section[data-testid="stSidebar"] {
                background: linear-gradient(180deg, #040914 0%, #071324 100%) !important;
                border-right: 1px solid rgba(0, 255, 156, 0.28) !important;
            }
            h1, h2, h3 {
                font-family: 'Chakra Petch', sans-serif !important;
                font-weight: 700 !important;
                letter-spacing: 0.05em !important;
                text-transform: uppercase !important;
                color: #F8FAFC !important;
                text-shadow: 0 0 16px rgba(0, 200, 255, 0.32) !important;
            }
            h1::after, h2::after {
                content: "_";
                color: #00FF9C;
                margin-left: 2px;
            }
            div[data-testid="stMetric"] {
                padding: 20px 24px !important;
                gap: 8px !important;
                min-height: 126px !important;
                display: flex !important;
                flex-direction: column !important;
                justify-content: space-between !important;
                background:
                    linear-gradient(to right, #00FF9C 2px, transparent 2px) 0 0,
                    linear-gradient(to bottom, #00FF9C 2px, transparent 2px) 0 0,
                    linear-gradient(to left, #00C8FF 2px, transparent 2px) 100% 100%,
                    linear-gradient(to top, #00C8FF 2px, transparent 2px) 100% 100%,
                    linear-gradient(155deg, rgba(7, 18, 34, 0.92), rgba(4, 10, 20, 0.98)) !important;
                background-repeat: no-repeat !important;
                background-size: 12px 12px, 12px 12px, 12px 12px, 12px 12px, 100% 100% !important;
                border: 1px solid rgba(0, 200, 255, 0.28) !important;
                border-radius: 4px !important;
                box-shadow: 0 8px 26px rgba(0, 0, 0, 0.65) !important;
            }
            div[data-testid="stVerticalBlockBorderWrapper"] {
                padding: 18px 22px !important;
                background:
                    linear-gradient(to right, #00FF9C 2px, transparent 2px) 0 0,
                    linear-gradient(to bottom, #00FF9C 2px, transparent 2px) 0 0,
                    linear-gradient(to left, #00C8FF 2px, transparent 2px) 100% 100%,
                    linear-gradient(to top, #00C8FF 2px, transparent 2px) 100% 100%,
                    linear-gradient(155deg, rgba(7, 18, 34, 0.90), rgba(4, 10, 20, 0.96)) !important;
                background-repeat: no-repeat !important;
                background-size: 12px 12px, 12px 12px, 12px 12px, 12px 12px, 100% 100% !important;
                border: 1px solid rgba(0, 200, 255, 0.26) !important;
                border-radius: 4px !important;
                box-shadow: 0 6px 24px rgba(0, 0, 0, 0.65) !important;
            }
            div[data-testid="stMetricLabel"] p {
                font-family: 'JetBrains Mono', monospace !important;
                font-size: 0.72rem !important;
                letter-spacing: 0.14em !important;
                color: #38BDF8 !important;
            }
            div[data-testid="stMetricValue"] {
                font-family: 'JetBrains Mono', monospace !important;
                font-weight: 700 !important;
                color: #00FF9C !important;
                text-shadow: 0 0 14px rgba(0, 255, 156, 0.42) !important;
            }
            .stButton > button {
                font-family: 'JetBrains Mono', monospace !important;
                font-size: 0.76rem !important;
                font-weight: 600 !important;
                letter-spacing: 0.04em !important;
                text-transform: uppercase !important;
                border-radius: 3px !important;
                border: 1px solid rgba(0, 200, 255, 0.45) !important;
                background: linear-gradient(135deg, rgba(6, 78, 115, 0.42) 0%, rgba(5, 14, 28, 0.95) 100%) !important;
                color: #E0F2FE !important;
                transition: all 0.18s ease !important;
            }
            .stButton > button:hover {
                border-color: #00FF9C !important;
                background: linear-gradient(135deg, rgba(0, 255, 156, 0.22) 0%, rgba(6, 85, 127, 0.55) 100%) !important;
                box-shadow: 0 0 16px rgba(0, 255, 156, 0.35) !important;
                color: #00FF9C !important;
            }
            div[data-baseweb="tab-list"] {
                gap: 6px !important;
                background: rgba(5, 12, 24, 0.92) !important;
                padding: 5px !important;
                border-radius: 4px !important;
                border: 1px solid rgba(0, 200, 255, 0.25) !important;
            }
            button[data-baseweb="tab"] {
                font-family: 'JetBrains Mono', monospace !important;
                font-size: 0.76rem !important;
                text-transform: uppercase !important;
                color: #94A3B8 !important;
            }
            button[data-baseweb="tab"][aria-selected="true"] {
                background: rgba(0, 255, 156, 0.14) !important;
                border: 1px solid rgba(0, 255, 156, 0.55) !important;
                color: #00FF9C !important;
            }
            div[data-baseweb="select"] > div {
                background-color: #061222 !important;
                border: 1px solid rgba(0, 200, 255, 0.42) !important;
                color: #E2E8F0 !important;
                border-radius: 3px !important;
            }
            div[data-baseweb="select"] span {
                color: #E2E8F0 !important;
                font-family: 'JetBrains Mono', monospace !important;
            }
            code, pre {
                font-family: 'JetBrains Mono', monospace !important;
                color: #00FF9C !important;
                background: rgba(4, 12, 22, 0.95) !important;
                border: 1px solid rgba(0, 255, 156, 0.32) !important;
            }
            .cyber-console-strip {
                font-family: 'JetBrains Mono', monospace;
                font-size: 0.74rem;
                line-height: 1.55;
                padding: 10px 14px;
                margin-bottom: 14px;
                border-radius: 3px;
                background: rgba(3, 9, 18, 0.95);
                border: 1px solid rgba(0, 255, 156, 0.30);
                border-left: 3px solid #00FF9C;
                color: #94A3B8;
            }
            .cyber-console-strip span.ok { color: #00FF9C; font-weight: 600; }
            .cyber-console-strip span.sys { color: #00C8FF; font-weight: 600; }
            </style>
            """,
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            """
            <style>
            @import url('https://fonts.googleapis.com/css2?family=Chakra+Petch:wght@500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap');

            html, body, [class*="css"] {
                font-family: 'Chakra Petch', sans-serif !important;
            }
            header[data-testid="stHeader"] {
                background: #F4F7FA !important;
            }
            html body .stApp {
                background-color: #F4F7FA !important;
                background-image: radial-gradient(rgba(6, 85, 127, 0.14) 1px, transparent 1px) !important;
                background-size: 16px 16px !important;
                color: #0F172A !important;
            }
            html body section[data-testid="stSidebar"] {
                background-color: #FFFFFF !important;
                border-right: 1px solid #CBD5E1 !important;
            }
            html body h1, html body h2, html body h3 {
                font-family: 'Chakra Petch', sans-serif !important;
                color: #0B192C !important;
                background: none !important;
                -webkit-text-fill-color: #0B192C !important;
                text-shadow: none !important;
            }
            html body div[data-testid="stMetric"],
            html body div[data-testid="stVerticalBlockBorderWrapper"] {
                background: #FFFFFF !important;
                border: 1px solid #CBD5E1 !important;
                border-left: 3px solid #06557F !important;
                border-radius: 6px !important;
                box-shadow: 0 2px 8px rgba(15, 23, 42, 0.06) !important;
            }
            html body div[data-testid="stMetricLabel"] p {
                font-family: 'JetBrains Mono', monospace !important;
                color: #475569 !important;
            }
            html body div[data-testid="stMetricValue"] {
                font-family: 'JetBrains Mono', monospace !important;
                color: #06557F !important;
                text-shadow: none !important;
            }
            html body div[data-baseweb="select"] > div,
            html body div[data-baseweb="base-input"] > div,
            html body input {
                background-color: #FFFFFF !important;
                border: 1px solid #94A3B8 !important;
                color: #0F172A !important;
                border-radius: 4px !important;
            }
            html body div[data-baseweb="select"] span,
            html body div[data-baseweb="select"] div,
            html body ul[data-baseweb="menu"],
            html body ul[data-baseweb="menu"] li {
                background-color: #FFFFFF !important;
                color: #0F172A !important;
            }
            html body div[data-testid="stAlert"] {
                background-color: #ECFDF5 !important;
                border: 1px solid #10BA71 !important;
                color: #064E3B !important;
            }
            html body div[data-testid="stAlert"] p {
                color: #064E3B !important;
            }
            html body code, html body pre {
                font-family: 'JetBrains Mono', monospace !important;
                background-color: #E2E8F0 !important;
                color: #0F172A !important;
                border: 1px solid #CBD5E1 !important;
            }
            html body .stButton > button {
                font-family: 'JetBrains Mono', monospace !important;
                background: #FFFFFF !important;
                color: #0B192C !important;
                border: 1px solid #06557F !important;
                border-radius: 4px !important;
            }
            html body .stButton > button:hover {
                background: #06557F !important;
                color: #FFFFFF !important;
            }
            .cyber-console-strip {
                font-family: 'JetBrains Mono', monospace;
                font-size: 0.74rem;
                line-height: 1.55;
                padding: 10px 14px;
                margin-bottom: 14px;
                border-radius: 4px;
                background: #FFFFFF;
                border: 1px solid #CBD5E1;
                border-left: 3px solid #06557F;
                color: #334155;
            }
            .cyber-console-strip span.ok { color: #059669; font-weight: 700; }
            .cyber-console-strip span.sys { color: #06557F; font-weight: 700; }
            </style>
            """,
            unsafe_allow_html=True,
        )


# ---------------------------------------------------------------------------
# 6. PANTALLA DE ACCESO RBAC (SIN CREDENCIALES POR DEFECTO)
# ---------------------------------------------------------------------------
def render_auth_gate() -> dict[str, str] | None:
    if "auth_user" in st.session_state and st.session_state["auth_user"]:
        return st.session_state["auth_user"]

    users = load_rbac_users()
    col_l, col_c, col_r = st.columns([1, 1.4, 1])
    with col_c:
        st.markdown("## ◈ AEGIS LOCAL SOC // ACCESO RBAC")
        if not users:
            st.info("Primera inicialización detectada. Crea tu cuenta local cifrada con PBKDF2-HMAC-SHA256.")
            with st.form("rbac_setup_form"):
                full_name = st.text_input("Nombre del Analista", value="Analista SOC")
                username = st.text_input("Usuario de acceso", value="analista")
                role = st.selectbox(
                    "Rol Operativo",
                    [
                        "Analista Senior (Contención + Simulación)",
                        "Auditor (Solo Lectura + Informes ENS)",
                    ],
                )
                pw1 = st.text_input("Contraseña (mín. 8 caracteres)", type="password")
                pw2 = st.text_input("Confirmar contraseña", type="password")
                if st.form_submit_button("◈ Registrar Credencial Local", use_container_width=True):
                    if len(pw1) < 8:
                        st.error("La contraseña debe tener al menos 8 caracteres.")
                    elif pw1 != pw2:
                        st.error("Las contraseñas no coinciden.")
                    elif not username.strip():
                        st.error("Indica un nombre de usuario válido.")
                    else:
                        save_rbac_user(username, full_name, role, pw1)
                        st.success("Credencial registrada correctamente. Inicia sesión.")
                        st.rerun()
        else:
            with st.form("rbac_login_form"):
                username = st.text_input("Usuario")
                password = st.text_input("Contraseña", type="password")
                if st.form_submit_button("◈ Iniciar Sesión en Consola SOC", use_container_width=True):
                    u_rec = users.get(username.strip().lower())
                    if u_rec and verify_password(password, u_rec["salt"], u_rec["password_hash"]):
                        st.session_state["auth_user"] = u_rec
                        log_telemetry(f"AUTH_OK // Sesión iniciada por {u_rec['username']} ({u_rec['role']})")
                        st.rerun()
                    else:
                        st.error("Credenciales inválidas.")
    return None


# ---------------------------------------------------------------------------
# 7. APLICACIÓN PRINCIPAL
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# 6B. FUNCIONES EXPORTADAS PARA TESTS Y L?GICA SOAR HITL
# ---------------------------------------------------------------------------

def enrich_triaged_alerts_with_cti(db_path: str) -> int:
    """Enriquece alertas con reputaci?n CTI local/externa y eleva severidad si hay coincidencia."""
    hits = 0
    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT id, src_ip, severity, agent_summary FROM alerts WHERE status IN ('NEW', 'TRIAGED')"
        ).fetchall()
        for r in rows:
            summary_txt = str(r["agent_summary"] or "")
            if "[CTI HIT:" in summary_txt:
                continue
            cti = enrich_ip(str(r["src_ip"]), db_path=db_path, allow_external_lookup=True)
            if cti.get("malicious"):
                tag = f"[CTI HIT: {cti['source']} | Score {cti['confidence_score']}/100]"
                new_summary = f"{tag} {summary_txt}".strip()
                conn.execute(
                    "UPDATE alerts SET severity = 'CRITICAL', agent_summary = ? WHERE id = ?",
                    (new_summary, int(r["id"])),
                )
                conn.execute(
                    "UPDATE proposed_actions SET rationale = ? || ' ' || rationale WHERE alert_id = ? AND rationale NOT LIKE '[CTI HIT:%'",
                    (tag, int(r["id"])),
                )
                hits += 1
        conn.commit()
    return hits


def compute_soc_kpis(
    alerts_or_db: list[dict[str, Any]] | str | Path | None = None,
    actions: list[dict[str, Any]] | None = None,
    *,
    db_path: str | Path | None = None,
    alerts: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    target_db = db_path if db_path is not None else (
        alerts_or_db if isinstance(alerts_or_db, (str, Path)) else None
    )
    if target_db is not None:
        db_str = str(target_db)
        alerts_list = load_alerts(db_str)
        actions_list = load_actions(db_str) if actions is None else list(actions)
    else:
        alerts_list = list(alerts if alerts is not None else (alerts_or_db or []))
        actions_list = list(actions or [])

    total_alerts = len(alerts_list)
    high_crit = sum(
        1 for a in alerts_list if str(a.get("severity") or "").upper() in ("HIGH", "CRITICAL")
    )
    critical_cnt = sum(
        1 for a in alerts_list if str(a.get("severity") or "").upper() == "CRITICAL"
    )
    high_cnt = sum(
        1 for a in alerts_list if str(a.get("severity") or "").upper() == "HIGH"
    )
    pending_soar = sum(
        1 for act in actions_list if str(act.get("approval_status") or "").upper() == "PENDING"
    )
    approved_soar = sum(
        1
        for act in actions_list
        if str(act.get("approval_status") or "").upper() in ("APPROVED", "EXECUTED")
    )
    rejected_soar = sum(
        1 for act in actions_list if str(act.get("approval_status") or "").upper() == "REJECTED"
    )
    triaged_cnt = sum(
        1 for a in alerts_list if str(a.get("status") or "").upper() in ("TRIAGED", "RESOLVED")
    )
    coverage = round((triaged_cnt / total_alerts) * 100.0, 1) if total_alerts else 0.0

    return {
        "total_alerts": total_alerts,
        "high_critical": high_crit,
        "high_critical_alerts": high_crit,
        "high_crit_alerts": high_crit,
        "critical_alerts": critical_cnt,
        "high_alerts": high_cnt,
        "automation_rate": coverage,
        "triage_coverage_pct": coverage,
        "triage_coverage": int(round(coverage)),
        "pending_actions": pending_soar,
        "pending_soar": pending_soar,
        "approved_actions": approved_soar,
        "executed_actions": approved_soar,
        "rejected_actions": rejected_soar,
        "triaged_alerts": triaged_cnt,
    }


def apply_human_decision(
    *args: Any,
    db_path: str | Path | None = None,
    action_id: int | None = None,
    decision: str | bool | None = None,
    approved: bool | None = None,
    reviewer: str | None = None,
    reviewed_by: str | None = None,
    analyst: str | None = None,
    **kwargs: Any,
) -> str:
    if args:
        if isinstance(args[0], (str, Path)):
            db_path = args[0]
            if len(args) > 1 and action_id is None:
                action_id = int(args[1])
            if len(args) > 2 and decision is None:
                decision = args[2]
            if len(args) > 3 and reviewer is None:
                reviewer = str(args[3])
        else:
            action_id = int(args[0])
            if len(args) > 1 and decision is None:
                decision = args[1]
            if len(args) > 2 and reviewer is None:
                reviewer = str(args[2])
            if len(args) > 3 and db_path is None:
                db_path = args[3]

    db_str = str(db_path or "data/soc.db")
    act_id = int(action_id or 0)
    who = str(reviewed_by or reviewer or analyst or "analyst")

    if approved is not None:
        is_approve = bool(approved)
    elif isinstance(decision, bool):
        is_approve = decision
    else:
        norm = str(decision or "APPROVE").strip().upper()
        is_approve = norm in ("APPROVE", "APPROVED", "EXECUTE", "EXECUTED", "ACCEPT", "ACCEPTED", "TRUE", "1")

    final_status = "EXECUTED" if is_approve else "REJECTED"
    now_ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    ensure_schema(db_str)
    with sqlite3.connect(db_str) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT id, alert_id, target_ip FROM proposed_actions WHERE id = ?",
            (act_id,),
        ).fetchone()
        if row is None:
            raise ValueError(f"Action SOAR #{act_id} not found in {db_str}")

        conn.execute(
            """
            UPDATE proposed_actions
            SET approval_status = ?, reviewed_by = ?, reviewed_at = ?
            WHERE id = ?
            """,
            (final_status, who, now_ts, act_id),
        )
        if is_approve and row["alert_id"]:
            conn.execute(
                "UPDATE alerts SET status = 'RESOLVED' WHERE id = ?",
                (int(row["alert_id"]),),
            )
        conn.commit()

    return f"Action #{act_id} ({row['target_ip']}) -> {final_status} by {who}"


def main() -> None:
    is_dark = True
    inject_tactical_theme(is_dark)

    user = render_auth_gate()
    if user is None:
        return

    ollama_ok, ollama_models = check_ollama_online()
    is_senior = "Senior" in user.get("role", "")

    with st.sidebar:

        try:
            with sqlite3.connect(db_path) as _hconn:
                _hconn.row_factory = sqlite3.Row
                _has_hunt = _hconn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='hunt_findings'"
                ).fetchone()
                if _has_hunt:
                    _hrows = [
                        dict(r)
                        for r in _hconn.execute(
                            "SELECT id, created_at, hunt_type, suspect_ip, target_ip, beacon_count, "
                            "mean_interval_sec, cv_jitter, mitre_technique, confidence "
                            "FROM hunt_findings ORDER BY id DESC LIMIT 20"
                        ).fetchall()
                    ]
                    if _hrows:
                        with st.expander(f"🎯 Hallazgos de Threat Hunting Proactivo ({len(_hrows)})", expanded=True):
                            st.dataframe(_hrows, use_container_width=True, hide_index=True)
        except Exception:
            pass

        st.markdown("### ◈ AEGIS LOCAL SOC")
        st.markdown(f"**{user.get('full_name', 'Analista')}**")
        st.caption(user.get("role", ""))

        if ollama_ok:
            model_tag = ollama_models[0] if ollama_models else "qwen2.5:7b"
            st.success(f"◆ Ollama LLM Activo ({model_tag})")
        else:
            st.warning("◆ Ollama Offline (Modo Determinista)")

        st.divider()
        st.toggle("◐ Modo Oscuro", value=True, key="dark_mode")
        db_label = st.selectbox("Base de Datos / Sede:", list(DEFAULT_DBS.keys()))
        db_path = DEFAULT_DBS[db_label]
        ensure_schema(db_path)

        st.divider()
        if st.button("⏻ Cerrar Sesión", use_container_width=True):
            st.session_state["auth_user"] = None
            st.rerun()

    # Tira superior de telemetría de consola
    llm_label = "OLLAMA_LOCAL" if ollama_ok else "DETERMINISTIC_CORE"
    st.markdown(
        f"""
        <div class="cyber-console-strip">
            <div><span class="sys">[SYS_TELEMETRY // GRID_01]</span> SUBNET: <span class="ok">192.168.1.0/24</span> &nbsp;|&nbsp; ML_MODEL: <span class="ok">ISOLATION_FOREST_8D</span> &nbsp;|&nbsp; ENGINE: <span class="ok">{llm_label}</span> &nbsp;|&nbsp; SOAR_LOCK: <span class="sys">HITL_ARMED</span></div>
            <div><span class="ok">&gt;_</span> DB_TARGET: {db_path} // PACKET_WINDOW=10s // AUTH=PBKDF2_SHA256 // ZERO_CLOUD_LEAK</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown("# ◈ CENTRO DE OPERACIONES DE SEGURIDAD")
    st.caption(
        f"Sede: {db_label} · Pipeline Híbrido: 8-Feature Extractor -> IsolationForest -> Triaje MITRE -> SOAR HITL"
    )

    # Panel de Control Operativo en Vivo
    with st.container(border=True):
        st.markdown("**// Pipeline Operativo en Vivo (Etapa 1 ML + Etapa 2 Agentes)**")
        b1, b2, b3, b4 = st.columns(4)
        with b1:
            if st.button("[01] Analizar PCAP (IsolationForest)", use_container_width=True):
                n_new = run_stage1_ml_pcap(db_path)
                st.toast(f"Etapa 1 ML completada: {n_new} anomalías detectadas.")
                st.rerun()
        with b2:
            if st.button("[02] Ejecutar Triaje Tier-1", use_container_width=True):
                n_triaged = run_stage2_triage(db_path, use_llm=ollama_ok)
                st.toast(f"Etapa 2 Triaje completada: {n_triaged} alertas clasificadas.")
            if st.button("🌐 Sincronizar Feeds CTI", use_container_width=True):
                cti_stats = sync_osint_feeds(db_path=db_path)
                cti_hits = enrich_triaged_alerts_with_cti(db_path)
                st.toast(f"CTI actualizado: {cti_stats.get('total_synced', 0)} IOCs | {cti_hits} alertas elevadas.")
            if st.button("🎯 Lanzar Threat Hunt", use_container_width=True):
                hunt_res = run_proactive_hunt(db_path=db_path)
                st.toast(f"Threat Hunt: {hunt_res.get('findings_count', 0)} hallazgos | {hunt_res.get('soar_escalations', 0)} propuestas SOAR.")
                st.rerun()
        with b3:
            if st.button("[03] Simular Kill Chain (4 Fases)", use_container_width=True, disabled=not is_senior):
                simulate_kill_chain_4phases(db_path)
                st.toast("Simulación Purple Team de 4 fases inyectada.")
                st.rerun()
        with b4:
            if st.button("[00] Reiniciar Entorno Demo", use_container_width=True, disabled=not is_senior):
                reset_demo_db(db_path)
                st.toast("Entorno reiniciado.")
                st.rerun()

    alerts = load_alerts(db_path)
    actions = load_actions(db_path)

    total_alerts = len(alerts)
    high_crit = sum(1 for a in alerts if str(a.get("severity")).upper() in ("HIGH", "CRITICAL"))
    pending_soar = sum(1 for act in actions if str(act.get("approval_status")).upper() == "PENDING")
    triaged_cnt = sum(1 for a in alerts if str(a.get("status")).upper() in ("TRIAGED", "RESOLVED"))
    coverage = int(round((triaged_cnt / total_alerts) * 100)) if total_alerts else 0

    k1, k2, k3, k4 = st.columns(4)
    k1.metric("ALERTAS ML", str(total_alerts), "Ventanas anómalas (10s)")
    k2.metric("ALTA / CRÍTICA", str(high_crit), "Incidentes prioritarios")
    k3.metric("PENDIENTES SOAR", str(pending_soar), "Esperando firma humana")
    k4.metric("COBERTURA TRIAJE", f"{coverage}%", "Clasificación MITRE")

    # Consola de ejecución en tiempo real
    logs = st.session_state.get("telemetry_logs", [])
    if logs:
        with st.expander("▸ Consola de Telemetría ML & Agentes en Vivo", expanded=False):
            st.code("\n".join(logs[:12]), language="text")

    tab_kc, tab_soar, tab_chat = st.tabs(
        [
            "▸ Kill Chain, ML y Gráficas",
            "▸ Contención SOAR y Auditoría ENS",
            "▸ Copiloto SOC Local",
        ]
    )

    # -----------------------------------------------------------------------
    # PESTAÑA 1: KILL CHAIN SVG + INSPECTOR 8 FEATURES + GRÁFICAS ALTAIR
    # -----------------------------------------------------------------------
    with tab_kc:
        st.markdown("## ▸ CADENA DE ATAQUE (KILL CHAIN) E INSPECTOR DE 8 CARACTERÍSTICAS ML")
        if not alerts:
            st.info("No hay alertas registradas todavía. Pulsa [01] Analizar PCAP o [03] Simular Kill Chain arriba.")
        else:
            ips = sorted({str(a["src_ip"]) for a in alerts})
            default_idx = ips.index("192.168.1.214") if "192.168.1.214" in ips else 0
            selected_ip = st.selectbox("IP Origen bajo inspección:", ips, index=default_idx)
            ip_alerts = [a for a in alerts if str(a["src_ip"]) == selected_ip]
            ip_actions = [act for act in actions if str(act["target_ip"]) == selected_ip]

            def match_phase(code_prefix: str) -> list[dict[str, Any]]:
                return [a for a in ip_alerts if code_prefix in str(a.get("mitre_technique") or "")]

            p1 = match_phase("T1046")
            p2 = match_phase("T1110")
            p3 = match_phase("T1071")
            p4 = match_phase("T1048")
            p5_pending = any(act.get("approval_status") == "PENDING" for act in ip_actions)
            p5_exec = any(act.get("approval_status") == "EXECUTED" for act in ip_actions)

            card_bg = "#071324" if is_dark else "#FFFFFF"
            txt_main = "#F8FAFC" if is_dark else "#0F172A"
            txt_sub = "#94A3B8" if is_dark else "#475569"

            def node_style(active: bool, is_containment: bool = False) -> tuple[str, str, str]:
                if is_containment:
                    if p5_exec:
                        return ("#00FF9C", "rgba(0,255,156,0.14)" if is_dark else "#ECFDF5", "EXECUTED")
                    if p5_pending:
                        return ("#00C8FF", "rgba(0,200,255,0.14)" if is_dark else "#EFF6FF", "PENDING")
                    return ("#475569", card_bg, "IDLE")
                if active:
                    return ("#F43F5E", "rgba(244,63,94,0.14)" if is_dark else "#FFF1F2", "DETECTADO")
                return ("#334155", card_bg, "SIN EVIDENCIA")

            s1 = node_style(bool(p1))
            s2 = node_style(bool(p2))
            s3 = node_style(bool(p3))
            s4 = node_style(bool(p4))
            s5 = node_style(False, is_containment=True)

            svg_html = f"""
            <div style="display:flex;justify-content:center;margin:10px 0 14px 0;overflow-x:auto;">
            <svg width="960" height="122" viewBox="0 0 960 122" xmlns="http://www.w3.org/2000/svg">
              <defs>
                <marker id="arr" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
                  <path d="M0,0 L0,6 L7,3 z" fill="#00C8FF"/>
                </marker>
              </defs>
              <g transform="translate(10,12)">
                <rect width="166" height="96" rx="6" fill="{s1[1]}" stroke="{s1[0]}" stroke-width="1.8"/>
                <text x="14" y="24" fill="{txt_sub}" font-family="monospace" font-size="11">FASE 1 · T1046</text>
                <text x="14" y="48" fill="{txt_main}" font-family="sans-serif" font-weight="700" font-size="14">Reconocimiento</text>
                <text x="14" y="76" fill="{s1[0]}" font-family="monospace" font-weight="700" font-size="11">{s1[2]} ({len(p1)})</text>
              </g>
              <line x1="180" y1="60" x2="202" y2="60" stroke="#00C8FF" stroke-width="1.8" stroke-dasharray="4,3" marker-end="url(#arr)"/>
              <g transform="translate(206,12)">
                <rect width="166" height="96" rx="6" fill="{s2[1]}" stroke="{s2[0]}" stroke-width="1.8"/>
                <text x="14" y="24" fill="{txt_sub}" font-family="monospace" font-size="11">FASE 2 · T1110</text>
                <text x="14" y="48" fill="{txt_main}" font-family="sans-serif" font-weight="700" font-size="14">Fuerza Bruta</text>
                <text x="14" y="76" fill="{s2[0]}" font-family="monospace" font-weight="700" font-size="11">{s2[2]} ({len(p2)})</text>
              </g>
              <line x1="376" y1="60" x2="398" y2="60" stroke="#00C8FF" stroke-width="1.8" stroke-dasharray="4,3" marker-end="url(#arr)"/>
              <g transform="translate(402,12)">
                <rect width="166" height="96" rx="6" fill="{s3[1]}" stroke="{s3[0]}" stroke-width="1.8"/>
                <text x="14" y="24" fill="{txt_sub}" font-family="monospace" font-size="11">FASE 3 · T1071.004</text>
                <text x="14" y="48" fill="{txt_main}" font-family="sans-serif" font-weight="700" font-size="14">Túnel / C2 DNS</text>
                <text x="14" y="76" fill="{s3[0]}" font-family="monospace" font-weight="700" font-size="11">{s3[2]} ({len(p3)})</text>
              </g>
              <line x1="572" y1="60" x2="594" y2="60" stroke="#00C8FF" stroke-width="1.8" stroke-dasharray="4,3" marker-end="url(#arr)"/>
              <g transform="translate(598,12)">
                <rect width="166" height="96" rx="6" fill="{s4[1]}" stroke="{s4[0]}" stroke-width="1.8"/>
                <text x="14" y="24" fill="{txt_sub}" font-family="monospace" font-size="11">FASE 4 · T1048</text>
                <text x="14" y="48" fill="{txt_main}" font-family="sans-serif" font-weight="700" font-size="14">Exfiltración</text>
                <text x="14" y="76" fill="{s4[0]}" font-family="monospace" font-weight="700" font-size="11">{s4[2]} ({len(p4)})</text>
              </g>
              <line x1="768" y1="60" x2="790" y2="60" stroke="#00C8FF" stroke-width="1.8" stroke-dasharray="4,3" marker-end="url(#arr)"/>
              <g transform="translate(794,12)">
                <rect width="156" height="96" rx="6" fill="{s5[1]}" stroke="{s5[0]}" stroke-width="1.8"/>
                <text x="14" y="24" fill="{txt_sub}" font-family="monospace" font-size="11">FASE 5 · SOAR HITL</text>
                <text x="14" y="48" fill="{txt_main}" font-family="sans-serif" font-weight="700" font-size="14">Contención</text>
                <text x="14" y="76" fill="{s5[0]}" font-family="monospace" font-weight="700" font-size="11">{s5[2]}</text>
              </g>
            </svg>
            </div>
            """
            st.markdown(svg_html, unsafe_allow_html=True)

            selected_phase = st.session_state.setdefault("kc_phase", "Reconocimiento")
            pb1, pb2, pb3, pb4, pb5 = st.columns(5)
            if pb1.button("◆ Reconocimiento", use_container_width=True):
                selected_phase = st.session_state["kc_phase"] = "Reconocimiento"
            if pb2.button("◆ Fuerza Bruta", use_container_width=True):
                selected_phase = st.session_state["kc_phase"] = "Fuerza Bruta"
            if pb3.button("◆ Túnel / C2 DNS", use_container_width=True):
                selected_phase = st.session_state["kc_phase"] = "Túnel / C2 DNS"
            if pb4.button("◆ Exfiltración", use_container_width=True):
                selected_phase = st.session_state["kc_phase"] = "Exfiltración"
            if pb5.button("◈ Contención", use_container_width=True):
                selected_phase = st.session_state["kc_phase"] = "Contención"

            phase_map = {
                "Reconocimiento": (p1, "FASE 1 — T1046: Reconocimiento", "Escaneo de puertos y servicios activos en la subred"),
                "Fuerza Bruta": (p2, "FASE 2 — T1110: Fuerza Bruta", "Intentos repetitivos de autenticación sobre servicios expuestos"),
                "Túnel / C2 DNS": (p3, "FASE 3 — T1071.004: Túnel / C2 DNS", "Subdominios generados algorítmicamente (alta entropía Shannon)"),
                "Exfiltración": (p4, "FASE 4 — T1048: Exfiltración", "Transferencia saliente anómala fuera de la subred local"),
                "Contención": (ip_alerts, "FASE 5 — SOAR HITL: Contención", "Aislamiento de host sujeto a aprobación humana"),
            }
            target_list, phase_title, phase_desc = phase_map.get(selected_phase, (ip_alerts, "Inspector", ""))
            inspected = target_list[0] if target_list else ip_alerts[0]

            with st.container(border=True):
                st.markdown(f"### {phase_title}")
                st.caption(phase_desc)
                c_left, c_right = st.columns([1.05, 1.35])
                with c_left:
                    m1, m2 = st.columns(2)
                    sev_val = str(inspected.get("severity") or "NEW")
                    score_val = float(inspected.get("anomaly_score", -0.15))
                    risk_idx = min(100.0, max(10.0, round(abs(score_val) * 260.0, 1)))
                    m1.metric("Severidad", sev_val)
                    m2.metric("Índice Riesgo", f"{risk_idx}/100")
                    st.markdown(f"**Score IsolationForest:** `{score_val:.4f}`")
                    st.markdown(f"**Diagnóstico:** {inspected.get('agent_summary') or 'Pendiente de triaje Tier-1.'}")

                with c_right:
                    st.markdown("**Vector de 8 Características Extraídas (Ventana 10s)**")
                    feats = json.loads(inspected.get("features_json") or "{}")
                    norm_rows = [
                        {"Métrica": "Puertos Destino Únicos", "Valor (%)": min(100.0, float(feats.get("unique_dst_ports", 0)))},
                        {"Métrica": "Ratio SYN/ACK", "Valor (%)": min(100.0, float(feats.get("syn_ack_ratio", 0)))},
                        {"Métrica": "Entropía DNS Máx (bits)", "Valor (%)": min(100.0, (float(feats.get("max_dns_entropy", 0)) / 5.0) * 100.0)},
                        {"Métrica": "Consultas DNS (10s)", "Valor (%)": min(100.0, float(feats.get("dns_query_count", 0)) * 3.0)},
                        {"Métrica": "Paquetes / Ventana 10s", "Valor (%)": min(100.0, (float(feats.get("packet_count", 0)) / 10.0))},
                        {"Métrica": "Bytes Salientes", "Valor (%)": min(100.0, (float(feats.get("byte_count", 0)) / 15000.0))},
                        {"Métrica": "Tamaño Medio Paquete (B)", "Valor (%)": min(100.0, (float(feats.get("avg_packet_size", 0)) / 15.0))},
                        {"Métrica": "IPs Destino Únicas", "Valor (%)": min(100.0, float(feats.get("unique_dst_ips", 0)) * 10.0)},
                    ]
                    df_feat = pd.DataFrame(norm_rows)
                    chart_bg = "#06101E" if is_dark else "#FFFFFF"
                    axis_clr = "#CBD5E1" if is_dark else "#0F172A"
                    grid_clr = "#1E293B" if is_dark else "#E2E8F0"
                    bar_clr = "#00FF9C" if is_dark else "#06557F"

                    feat_chart = (
                        alt.Chart(df_feat)
                        .mark_bar(color=bar_clr, cornerRadiusEnd=3)
                        .encode(
                            x=alt.X("Valor (%):Q", scale=alt.Scale(domain=[0, 100]), title="Nivel Relativo (%)"),
                            y=alt.Y("Métrica:N", sort=None, title=None),
                            tooltip=["Métrica", "Valor (%)"],
                        )
                        .properties(height=215, background=chart_bg)
                        .configure_axis(labelColor=axis_clr, titleColor=axis_clr, gridColor=grid_clr)
                        .configure_view(strokeWidth=0)
                    )
                    st.altair_chart(feat_chart, use_container_width=True)

            st.markdown("## ▸ ANALÍTICA DE RIESGO Y TÉCNICAS MITRE ATT&CK")
            g1, g2 = st.columns(2)
            chart_bg = "#06101E" if is_dark else "#FFFFFF"
            axis_clr = "#CBD5E1" if is_dark else "#0F172A"
            grid_clr = "#1E293B" if is_dark else "#E2E8F0"

            with g1:
                st.markdown("**Índice de Riesgo por Ventana Anómala (0 – 100)**")
                df_risk = pd.DataFrame(
                    [
                        {
                            "ID": f"#{a['id']}",
                            "Riesgo": min(100.0, max(10.0, round(abs(float(a["anomaly_score"])) * 260.0, 1))),
                            "IP": a["src_ip"],
                        }
                        for a in reversed(alerts[:20])
                    ]
                )
                area_chart = (
                    alt.Chart(df_risk)
                    .mark_area(
                        line={"color": "#00C8FF" if is_dark else "#06557F"},
                        color=alt.Gradient(
                            gradient="linear",
                            stops=[
                                alt.GradientStop(color="rgba(0,255,156,0.45)" if is_dark else "rgba(6,85,127,0.35)", offset=0),
                                alt.GradientStop(color="rgba(6,16,30,0.05)" if is_dark else "rgba(255,255,255,0.05)", offset=1),
                            ],
                            x1=1,
                            x2=1,
                            y1=1,
                            y2=0,
                        ),
                    )
                    .encode(
                        x=alt.X("ID:N", title="Ventana"),
                        y=alt.Y("Riesgo:Q", scale=alt.Scale(domain=[0, 100]), title="Riesgo (0-100)"),
                        tooltip=["ID", "IP", "Riesgo"],
                    )
                    .properties(height=230, background=chart_bg)
                    .configure_axis(labelColor=axis_clr, titleColor=axis_clr, gridColor=grid_clr)
                    .configure_view(strokeWidth=0)
                )
                st.altair_chart(area_chart, use_container_width=True)

            with g2:
                st.markdown("**Distribución por Técnica MITRE ATT&CK**")
                df_mitre = pd.DataFrame(
                    [
                        {
                            "Técnica": str(a.get("mitre_technique") or "Sin Clasificar")[:38],
                            "Severidad": str(a.get("severity") or "NEW"),
                            "Conteo": 1,
                        }
                        for a in alerts
                    ]
                )
                mitre_chart = (
                    alt.Chart(df_mitre)
                    .mark_bar(cornerRadiusEnd=3)
                    .encode(
                        x=alt.X("sum(Conteo):Q", title="Alertas"),
                        y=alt.Y("Técnica:N", sort="-x", title=None),
                        color=alt.Color(
                            "Severidad:N",
                            scale=alt.Scale(
                                domain=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NEW"],
                                range=["#F43F5E", "#F59E0B", "#00C8FF", "#10BA71", "#64748B"],
                            ),
                        ),
                        tooltip=["Técnica", "Severidad", "sum(Conteo)"],
                    )
                    .properties(height=230, background=chart_bg)
                    .configure_axis(labelColor=axis_clr, titleColor=axis_clr, gridColor=grid_clr)
                    .configure_legend(labelColor=axis_clr, titleColor=axis_clr)
                    .configure_view(strokeWidth=0)
                )
                st.altair_chart(mitre_chart, use_container_width=True)

    # -----------------------------------------------------------------------
    # PESTAÑA 2: CONTENCIÓN SOAR HUMAN-IN-THE-LOOP Y AUDITORÍA ENS
    # -----------------------------------------------------------------------
    with tab_soar:
        st.markdown("## ▸ COLA DE CONTENCIÓN SOAR (HUMAN-IN-THE-LOOP)")
        pending_list = [a for a in actions if a.get("approval_status") == "PENDING"]
        if not pending_list:
            st.info("No hay acciones pendientes de firma humana.")
        else:
            for act in pending_list:
                with st.container(border=True):
                    st.markdown(f"**Acción #{act['id']} · {act['action_type']} -> `{act['target_ip']}`**")
                    st.code(act["command_preview"], language="bash")
                    st.caption(act["rationale"])
                    c_ok, c_no, _ = st.columns([1, 1, 3])
                    now_ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                    if c_ok.button(
                        f"✓ Aprobar y Aplicar #{act['id']}",
                        key=f"app_{act['id']}",
                        disabled=not is_senior,
                    ):
                        with sqlite3.connect(db_path) as conn:
                            conn.execute(
                                """
                                UPDATE proposed_actions
                                SET approval_status = 'EXECUTED', reviewed_by = ?, reviewed_at = ?
                                WHERE id = ?
                                """,
                                (user["username"], now_ts, int(act["id"])),
                            )
                            conn.execute(
                                "UPDATE alerts SET status = 'RESOLVED' WHERE id = ?",
                                (int(act["alert_id"]),),
                            )
                            conn.commit()
                        log_telemetry(f"SOAR_EXECUTED // Acción #{act['id']} aplicada sobre {act['target_ip']} por {user['username']}")
                        st.rerun()

                    if c_no.button(
                        f"✕ Descartar #{act['id']}",
                        key=f"rej_{act['id']}",
                        disabled=not is_senior,
                    ):
                        with sqlite3.connect(db_path) as conn:
                            conn.execute(
                                """
                                UPDATE proposed_actions
                                SET approval_status = 'REJECTED', reviewed_by = ?, reviewed_at = ?
                                WHERE id = ?
                                """,
                                (user["username"], now_ts, int(act["id"])),
                            )
                            conn.commit()
                        log_telemetry(f"SOAR_REJECTED // Acción #{act['id']} descartada por {user['username']}")
                        st.rerun()

        st.markdown("## ▸ TRAZABILIDAD Y EXPORTACIÓN ENS (RD 311/2022)")
        if actions:
            st.dataframe(pd.DataFrame(actions), use_container_width=True, hide_index=True)

        report_lines = [
            "# INFORME EJECUTIVO DE INCIDENTES Y TRAZABILIDAD ENS (RD 311/2022)",
            f"- **Fecha de generación (UTC):** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')}",
            f"- **Analista / Auditor:** {user.get('full_name')} ({user.get('role')})",
            f"- **Base de datos auditada:** `{db_path}`",
            f"- **Total alertas ML:** {total_alerts} | **Alta/Crítica:** {high_crit} | **Acciones SOAR:** {len(actions)}",
            "",
            "## Resumen de Incidentes Clasificados",
        ]
        for a in alerts[:25]:
            report_lines.append(
                f"- **Alerta #{a['id']}** | IP: `{a['src_ip']}` | Severidad: `{a.get('severity')}` | MITRE: `{a.get('mitre_technique')}` | {a.get('agent_summary')}"
            )
        st.download_button(
            "▤ Descargar Informe Ejecutivo ENS (.md)",
            data="\n".join(report_lines),
            file_name="informe_auditoria_ens_aegis_soc.md",
            mime="text/markdown",
        )

    # -----------------------------------------------------------------------
    # PESTAÑA 3: COPILOTO SOC LOCAL (OLLAMA)
    # -----------------------------------------------------------------------
    with tab_chat:
        st.markdown("## ▸ COPILOTO DE INVESTIGACIÓN SOC (100 % LOCAL)")
        chat_hist = st.session_state.setdefault("soc_chat", [])
        for msg in chat_hist:
            with st.chat_message(msg["role"]):
                st.markdown(msg["content"])

        prompt = st.chat_input("Pregunta sobre alertas activas, IPs sospechosas o técnicas MITRE ATT&CK...")
        if prompt:
            chat_hist.append({"role": "user", "content": prompt})
            with st.chat_message("user"):
                st.markdown(prompt)

            reply = ""
            if ollama_ok:
                try:
                    from src.agents.assistant_agent import assistant_agent

                    deps = build_agent_deps(db_path)
                    res = asyncio.run(assistant_agent.run(prompt, deps=deps))
                    reply = str(res.output)
                except Exception as exc:
                    reply = f"[Modo Respaldo] Error consultando agente Ollama ({exc}). Resumen local: {total_alerts} alertas registradas ({high_crit} de severidad Alta/Crítica) y {pending_soar} acciones pendientes de aprobación."
            else:
                reply = f"[Ollama Offline] Resumen directo de `{db_path}`: **{total_alerts}** ventanas anómalas detectadas, **{high_crit}** incidentes de severidad Alta/Crítica y **{pending_soar}** acciones esperando firma humana."

            chat_hist.append({"role": "assistant", "content": reply})
            with st.chat_message("assistant"):
                st.markdown(reply)


def _is_running_in_streamlit() -> bool:
    try:
        from streamlit.runtime.scriptrunner import get_script_run_ctx

        return get_script_run_ctx() is not None
    except Exception:
        return False


if __name__ == "__main__" or _is_running_in_streamlit():
    main()

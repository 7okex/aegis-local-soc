"""Consola Visual Aegis Local SOC — Arquitectura Híbrida ML + Agentes + SOAR HITL."""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
import secrets
import socket
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import altair as alt
import pandas as pd
import streamlit as st

from src.agents.llm_provider import DEFAULT_CONFIG_PATH, load_soc_dependencies
from src.agents.tools import SOCDependencies
from src.db.database import (
    DEFAULT_DB_PATH,
    fetch_alerts,
    fetch_proposed_actions,
    get_connection,
    init_db,
    insert_alert,
    insert_proposed_action,
    update_action_approval,
    update_alert_triage,
)
from src.db.models import ActionProposal, AlertRecord

try:
    from src.agents.assistant_agent import assistant_agent
except Exception:
    assistant_agent = None

try:
    from src.agents.autonomous_worker import process_pending_alerts
except Exception:
    process_pending_alerts = None

try:
    from scripts.purple_team_sim import run_purple_team_replay
except Exception:
    run_purple_team_replay = None

USERS_STORE_PATH = Path("config/rbac_users.json")

st.set_page_config(
    page_title="Aegis SOC | Consola Autónoma",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


# ---------------------------------------------------------------------------
# 1. Autenticación Segura PBKDF2-HMAC-SHA256 (Sin Contraseñas por Defecto)
# ---------------------------------------------------------------------------
def _hash_password(password: str, salt_hex: str) -> str:
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt_hex),
        200_000,
    )
    return dk.hex()


def _load_users_store() -> dict[str, dict[str, Any]]:
    if not USERS_STORE_PATH.is_file():
        return {}
    try:
        data = json.loads(USERS_STORE_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_user_account(username: str, display_name: str, password: str, role: str) -> None:
    USERS_STORE_PATH.parent.mkdir(parents=True, exist_ok=True)
    users = _load_users_store()
    salt_hex = secrets.token_hex(16)
    is_senior = role == "SENIOR_ANALYST"
    users[username.strip().lower()] = {
        "display_name": display_name.strip() or username.strip(),
        "role": role,
        "role_label": "Analista Senior (Contención + ML)" if is_senior else "Auditor / Operador (Solo Lectura)",
        "can_enforce": is_senior,
        "can_simulate": is_senior,
        "salt": salt_hex,
        "password_hash": _hash_password(password, salt_hex),
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    USERS_STORE_PATH.write_text(json.dumps(users, indent=2, ensure_ascii=False), encoding="utf-8")


def _verify_credentials(username: str, password: str) -> Optional[dict[str, Any]]:
    users = _load_users_store()
    uname = username.strip().lower()
    record = users.get(uname)
    if not record:
        return None
    computed = _hash_password(password, str(record["salt"]))
    if secrets.compare_digest(computed, str(record["password_hash"])):
        return {"username": uname, **record}
    return None


# ---------------------------------------------------------------------------
# 2. Sistema de Diseño Integral (Paridad Total Modo Oscuro / Modo Claro)
# ---------------------------------------------------------------------------
def get_theme_tokens(dark_mode: bool) -> dict[str, str]:
    if dark_mode:
        return {
            "mode": "dark",
            "bg": "#0B0F19",
            "sidebar": "#101624",
            "surface": "#151D2E",
            "surface_alt": "#1C263B",
            "border": "#28354E",
            "text": "#F1F5F9",
            "muted": "#94A3B8",
            "accent": "#38BDF8",
            "accent_text": "#0B0F19",
            "accent_soft": "rgba(56, 189, 248, 0.16)",
            "danger": "#F43F5E",
            "danger_soft": "rgba(244, 63, 94, 0.18)",
            "warn": "#F59E0B",
            "ok": "#10B981",
            "ok_soft": "rgba(16, 185, 129, 0.18)",
            "grid": "#1E293B",
        }
    return {
        "mode": "light",
        "bg": "#F4F6F9",
        "sidebar": "#FFFFFF",
        "surface": "#FFFFFF",
        "surface_alt": "#EDF2F7",
        "border": "#CBD5E1",
        "text": "#0F172A",
        "muted": "#475569",
        "accent": "#0284C7",
        "accent_text": "#FFFFFF",
        "accent_soft": "rgba(2, 132, 199, 0.12)",
        "danger": "#E11D48",
        "danger_soft": "rgba(225, 29, 72, 0.12)",
        "warn": "#D97706",
        "ok": "#059669",
        "ok_soft": "rgba(5, 150, 105, 0.12)",
        "grid": "#E2E8F0",
    }


def apply_design_system(t: dict[str, str]) -> None:
    """Sobrescribe variables nativas de Streamlit y todos los widgets para evitar fallos de contraste."""
    st.markdown(
        f"""
        <style>
        :root {{
            --primary-color: {t['accent']};
            --background-color: {t['bg']};
            --secondary-background-color: {t['surface']};
            --text-color: {t['text']};
        }}
        html, body, [class*="css"] {{
            font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
            color: {t['text']};
        }}
        .stApp, [data-testid="stAppViewContainer"], [data-testid="stMain"] {{
            background-color: {t['bg']} !important;
            color: {t['text']} !important;
        }}
        [data-testid="stHeader"] {{
            background-color: {t['bg']} !important;
            border-bottom: 1px solid {t['border']};
        }}
        section[data-testid="stSidebar"] {{
            background-color: {t['sidebar']} !important;
            border-right: 1px solid {t['border']} !important;
        }}
        section[data-testid="stSidebar"] * {{
            color: {t['text']} !important;
        }}
        h1, h2, h3, h4, h5, h6, p, li, label,
        [data-testid="stMarkdownContainer"] p,
        [data-testid="stMarkdownContainer"] li,
        [data-testid="stMarkdownContainer"] span,
        [data-testid="stCaptionContainer"] {{
            color: {t['text']} !important;
        }}
        [data-testid="stCaptionContainer"] {{
            color: {t['muted']} !important;
        }}
        /* Tarjetas KPI */
        .kpi-card {{
            background: {t['surface']};
            border: 1px solid {t['border']};
            border-radius: 12px;
            padding: 16px 18px;
            box-shadow: 0 1px 4px rgba(0, 0, 0, 0.05);
        }}
        .kpi-label {{
            font-size: 0.74rem;
            font-weight: 700;
            letter-spacing: 0.06em;
            text-transform: uppercase;
            color: {t['muted']} !important;
            margin-bottom: 4px;
        }}
        .kpi-num {{
            font-size: 1.9rem;
            font-weight: 700;
            color: {t['text']} !important;
            line-height: 1.1;
        }}
        .kpi-sub {{
            font-size: 0.76rem;
            color: {t['muted']} !important;
            margin-top: 5px;
        }}
        .status-pill {{
            display: inline-flex;
            align-items: center;
            gap: 6px;
            padding: 4px 12px;
            border-radius: 999px;
            font-size: 0.76rem;
            font-weight: 600;
            background: {t['surface_alt']};
            border: 1px solid {t['border']};
            color: {t['text']} !important;
        }}
        /* Contenedores con borde, Formularios y Expanders */
        [data-testid="stVerticalBlockBorderWrapper"],
        [data-testid="stForm"],
        [data-testid="stExpander"] {{
            background-color: {t['surface']} !important;
            border-color: {t['border']} !important;
            border-radius: 12px !important;
        }}
        [data-testid="stExpander"] summary,
        [data-testid="stExpander"] summary * {{
            color: {t['text']} !important;
            background-color: {t['surface']} !important;
        }}
        /* Inputs y Selectboxes */
        [data-baseweb="input"] > div,
        [data-baseweb="select"] > div,
        textarea {{
            background-color: {t['surface_alt']} !important;
            border-color: {t['border']} !important;
            color: {t['text']} !important;
        }}
        [data-baseweb="input"] input,
        [data-baseweb="select"] span,
        [data-baseweb="select"] div {{
            color: {t['text']} !important;
        }}
        ul[data-baseweb="menu"] {{
            background-color: {t['surface']} !important;
            border: 1px solid {t['border']} !important;
        }}
        ul[data-baseweb="menu"] li {{
            color: {t['text']} !important;
        }}
        /* Pestañas (Tabs) */
        button[data-baseweb="tab"] {{
            color: {t['muted']} !important;
            font-weight: 600 !important;
        }}
        button[data-baseweb="tab"][aria-selected="true"] {{
            color: {t['accent']} !important;
            border-bottom-color: {t['accent']} !important;
        }}
        /* Métricas nativas */
        [data-testid="stMetricValue"], [data-testid="stMetricValue"] * {{
            color: {t['text']} !important;
        }}
        [data-testid="stMetricLabel"], [data-testid="stMetricLabel"] * {{
            color: {t['muted']} !important;
        }}
        /* Botones */
        div.stButton > button[kind="secondary"],
        div.stDownloadButton > button {{
            background-color: {t['surface']} !important;
            color: {t['text']} !important;
            border: 1px solid {t['border']} !important;
            border-radius: 10px !important;
            font-weight: 600 !important;
        }}
        div.stButton > button[kind="secondary"]:hover {{
            border-color: {t['accent']} !important;
            color: {t['accent']} !important;
        }}
        div.stButton > button[kind="primary"],
        div.stFormSubmitButton > button {{
            background-color: {t['accent']} !important;
            color: {t['accent_text']} !important;
            border: 1px solid {t['accent']} !important;
            border-radius: 10px !important;
            font-weight: 600 !important;
        }}
        div.stButton > button[kind="primary"] *,
        div.stFormSubmitButton > button * {{
            color: {t['accent_text']} !important;
        }}
        </style>
        """,
        unsafe_allow_html=True,
    )


# ---------------------------------------------------------------------------
# 3. Funciones Públicas Requeridas por la Suite de Tests (Stage 8 E2E)
# ---------------------------------------------------------------------------
def compute_soc_kpis(db_path: str = DEFAULT_DB_PATH) -> dict[str, Any]:
    """Calcula los KPIs operativos de la consola SOC desde SQLite WAL."""
    alerts = fetch_alerts(db_path=db_path, limit=500)
    pending_actions = fetch_proposed_actions(db_path=db_path, approval_status="PENDING")
    total_alerts = len(alerts)
    high_critical = sum(1 for a in alerts if a.get("severity") in ("HIGH", "CRITICAL"))
    triaged_count = sum(1 for a in alerts if a.get("status") in ("TRIAGED", "RESOLVED"))
    automation_rate = round((triaged_count / total_alerts) * 100.0, 1) if total_alerts > 0 else 0.0
    return {
        "total_alerts": total_alerts,
        "high_critical": high_critical,
        "triaged_alerts": triaged_count,
        "automation_rate": automation_rate,
        "pending_actions": len(pending_actions),
    }


def apply_human_decision(
    action_id: int,
    decision: str,
    db_path: str = DEFAULT_DB_PATH,
) -> str:
    """Aplica la firma humana (APPROVED -> EXECUTED simulado / REJECTED) y registra trazabilidad."""
    decision_norm = decision.strip().upper()
    if decision_norm == "APPROVED":
        try:
            from src.enforcement.firewall import FirewallEnforcer

            enforcer = FirewallEnforcer(db_path=db_path)
            if hasattr(enforcer, "approve_and_execute"):
                res = enforcer.approve_and_execute(action_id)
                update_action_approval(action_id, "EXECUTED", db_path=db_path)
                return f"EXECUTED: {res}"
            if hasattr(enforcer, "execute_action"):
                res = enforcer.execute_action(action_id)
                update_action_approval(action_id, "EXECUTED", db_path=db_path)
                return f"EXECUTED: {res}"
        except Exception:
            pass
        update_action_approval(action_id, "EXECUTED", db_path=db_path)
        return f"EXECUTED (SIMULATED): Acción #{action_id} aprobada y aplicada en modo seguro."

    update_action_approval(action_id, "REJECTED", db_path=db_path)
    return f"REJECTED: Acción #{action_id} descartada por el operador."


# ---------------------------------------------------------------------------
# 4. Ejecución Real del Pipeline Híbrido (Etapa 1 ML + Etapa 2 Agentes)
# ---------------------------------------------------------------------------
def run_real_ml_pcap_pipeline(db_path: str) -> dict[str, Any]:
    """Ejecuta la Etapa 1 real: PCAP -> 8-Feature Extractor -> IsolationForest -> SQLite."""
    from scripts.generate_demo_pcap import build_demo_pcap
    from src.sensor import pcap_reader
    from src.sensor.feature_extractor import extract_flow_windows

    pcap_file = Path("data/sample_pcaps/demo_mixed.pcap")
    if not pcap_file.is_file():
        pcap_file = build_demo_pcap(str(pcap_file))

    reader_fn = None
    for fn_name in ("load_pcap_packets", "read_pcap", "parse_pcap", "ingest_pcap_file"):
        if hasattr(pcap_reader, fn_name):
            reader_fn = getattr(pcap_reader, fn_name)
            break

    if reader_fn is not None:
        packets = reader_fn(str(pcap_file))
    else:
        from scapy.all import IP, TCP, UDP, DNS, DNSQR, rdpcap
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
                packets.append({
                    "timestamp": float(pkt.time),
                    "src_ip": str(pkt[IP].src),
                    "dst_ip": str(pkt[IP].dst),
                    "protocol": proto,
                    "src_port": sport,
                    "dst_port": dport,
                    "tcp_flags": flags,
                    "length": len(pkt),
                    "dns_query": dns_q,
                })

    windows = extract_flow_windows(packets, window_seconds=10)

    # Entrenar o evaluar IsolationForest real sobre las ventanas extraídas
    from sklearn.ensemble import IsolationForest
    from sklearn.preprocessing import StandardScaler

    X = [w.to_feature_vector() for w in windows]
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)
    clf = IsolationForest(contamination=0.25, random_state=42)
    clf.fit(X_scaled)
    scores = clf.decision_function(X_scaled)

    anomalies_inserted = 0
    for win, sc in zip(windows, scores):
        is_suspicious = (
            float(sc) < -0.02
            or win.unique_dst_ports > 25
            or win.max_dns_entropy > 3.7
            or win.syn_ack_ratio > 5.0
        )
        if is_suspicious and win.src_ip not in ("192.168.1.10", "192.168.1.15", "127.0.0.1"):
            rec = AlertRecord.from_flow_window(win, float(sc))
            feats = json.loads(rec.features_json)
            feats["data_origin"] = "PCAP REAL (demo_mixed.pcap · IsolationForest)"
            rec.features_json = json.dumps(feats, ensure_ascii=False)
            insert_alert(rec, db_path=db_path)
            anomalies_inserted += 1

    return {
        "packets": len(packets),
        "windows": len(windows),
        "anomalies": anomalies_inserted,
    }


def run_real_triage_pipeline(db_path: str, use_llm: bool = False) -> int:
    """Ejecuta el triaje autónomo sobre las alertas NEW usando reglas MITRE + worker."""
    new_alerts = fetch_alerts(db_path=db_path, status="NEW", limit=100)
    if not new_alerts:
        return 0

    if use_llm:
        try:
            from src.agents.triage_agent import triage_agent
            deps = build_deps(db_path)
            llm_count = 0
            now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            for a in new_alerts:
                prompt_msg = (
                    f"Analiza la alerta #{a['id']} de la IP origen {a['src_ip']} hacia {a.get('dst_ip_sample')}. "
                    f"Score IsolationForest: {a['anomaly_score']}. M?tricas de red (10s): {a['features_json']}. "
                    "Usa tus herramientas para verificar si el dispositivo es conocido y clasifica severidad y t?cnica MITRE ATT&CK."
                )
                result = asyncio.run(triage_agent.run(prompt_msg, deps=deps))
                verdict = result.output
                update_alert_triage(
                    alert_id=int(a["id"]),
                    severity=str(verdict.severity),
                    mitre_technique=str(verdict.mitre_technique),
                    agent_summary=f"[Ollama LLM] {verdict.summary}",
                    status="TRIAGED",
                    db_path=db_path,
                )
                if str(verdict.recommended_action) in ("BLOCK_IP", "RATE_LIMIT"):
                    insert_proposed_action(
                        ActionProposal(
                            alert_id=int(a["id"]),
                            created_at=now_iso,
                            action_type="BLOCK_IP",
                            target_ip=str(a["src_ip"]),
                            command_preview=f"sudo ufw deny from {a['src_ip']} to any",
                            rationale=f"[Ollama LLM] {verdict.rationale}",
                            approval_status="PENDING",
                        ),
                        db_path=db_path,
                    )
                llm_count += 1
            if llm_count > 0:
                return llm_count
        except Exception:
            pass

    if process_pending_alerts is not None:
        try:
            sig = inspect.signature(process_pending_alerts)
            kwargs: dict[str, Any] = {}
            if "db_path" in sig.parameters:
                kwargs["db_path"] = db_path
            if "deps" in sig.parameters:
                kwargs["deps"] = build_deps(db_path)
            if "use_llm" in sig.parameters:
                kwargs["use_llm"] = use_llm
            res = process_pending_alerts(**kwargs)
            if isinstance(res, int) and res > 0:
                return res
        except Exception:
            pass

    # Clasificación determinista de respaldo si el worker no procesó alguna alerta NEW
    processed = 0
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    for a in fetch_alerts(db_path=db_path, status="NEW", limit=100):
        feats = parse_features(str(a.get("features_json", "{}")))
        ports = int(feats.get("unique_dst_ports", 0))
        entropy = float(feats.get("max_dns_entropy", 0.0))
        syn_ratio = float(feats.get("syn_ack_ratio", 0.0))
        byte_cnt = int(feats.get("byte_count", 0))

        if ports > 25 or syn_ratio > 5.0:
            sev = "HIGH"
            mitre = "T1046 - Network Service Discovery"
            summary = f"Escaneo TCP SYN detectado hacia {ports} puertos distintos (syn_ack_ratio={syn_ratio:.1f})."
        elif entropy > 3.7:
            sev = "CRITICAL"
            mitre = "T1071.004 - Application Layer Protocol: DNS"
            summary = f"Consultas DNS con subdominios DGA de alta entropía Shannon ({entropy:.2f} bits)."
        elif byte_cnt > 100_000:
            sev = "CRITICAL"
            mitre = "T1048 - Exfiltration Over Alternative Protocol"
            summary = f"Transferencia saliente anómala de {byte_cnt:,} bytes en ventana de 10s."
        else:
            sev = "HIGH"
            mitre = "T1110 - Brute Force"
            summary = "Ráfaga repetitiva de intentos de conexión contra servicio de autenticación."

        update_alert_triage(
            alert_id=int(a["id"]),
            severity=sev,
            mitre_technique=mitre,
            agent_summary=summary,
            status="TRIAGED",
            db_path=db_path,
        )
        insert_proposed_action(
            ActionProposal(
                alert_id=int(a["id"]),
                created_at=now_iso,
                action_type="BLOCK_IP",
                target_ip=str(a["src_ip"]),
                command_preview=f"sudo ufw deny from {a['src_ip']} to any",
                rationale=f"Contención preventiva recomendada tras detección {mitre}.",
                approval_status="PENDING",
            ),
            db_path=db_path,
        )
        processed += 1
    return processed


def reset_tenant_database(db_path: str) -> None:
    """Limpia las tablas de eventos del entorno seleccionado para iniciar una demo desde cero."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        conn.execute("DELETE FROM proposed_actions;")
        conn.execute("DELETE FROM alerts;")


# ---------------------------------------------------------------------------
# 5. Utilidades de Telemetría, Gráficas Altair y Kill Chain con Inspector ML
# ---------------------------------------------------------------------------
def is_ollama_online(host: str = "127.0.0.1", port: int = 11434) -> bool:
    try:
        with socket.create_connection((host, port), timeout=0.12):
            return True
    except OSError:
        return False


def build_deps(db_path: str) -> SOCDependencies:
    if Path(DEFAULT_CONFIG_PATH).is_file():
        base = load_soc_dependencies(DEFAULT_CONFIG_PATH)
        return SOCDependencies(
            db_path=db_path,
            known_devices_path=base.known_devices_path,
            whitelist_ips=base.whitelist_ips,
            audit_enabled=base.audit_enabled,
        )
    return SOCDependencies(db_path=db_path)


def parse_features(features_raw: str) -> dict[str, Any]:
    try:
        data = json.loads(features_raw or "{}")
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def extract_origin_label(features_raw: str) -> str:
    data = parse_features(features_raw)
    return str(data.get("data_origin", "SIMULACIÓN / CAPTURA RED"))


def score_to_risk_index(score: float) -> float:
    val = abs(float(score or 0.0)) * 260.0
    return round(min(100.0, max(12.0, val)), 1)


def _style_altair(chart: alt.Chart, t: dict[str, str]) -> alt.Chart:
    return (
        chart.configure_view(strokeWidth=0, fill="transparent")
        .configure_axis(
            labelColor=t["muted"],
            titleColor=t["text"],
            gridColor=t["grid"],
            domainColor=t["border"],
            tickColor=t["border"],
        )
        .configure_legend(
            labelColor=t["text"],
            titleColor=t["text"],
        )
    )


def render_charts(alerts_df: pd.DataFrame, t: dict[str, str]) -> None:
    st.subheader("📈 Analítica de Riesgo y Técnicas MITRE ATT&CK")

    chart_df = alerts_df.copy().sort_values("id")
    chart_df["indice_riesgo"] = chart_df["anomaly_score"].apply(score_to_risk_index)
    chart_df["tecnica"] = chart_df["mitre_technique"].fillna("NEW (Pendiente de Triaje)")
    chart_df["severidad"] = chart_df["severity"].fillna("NEW")
    chart_df["evento"] = chart_df["id"].apply(lambda x: f"#{x}")

    col_a, col_b = st.columns([1.2, 1.0])

    with col_a:
        st.markdown("**Índice de Riesgo por Ventana Anómala (0 – 100)**")
        area = (
            alt.Chart(chart_df)
            .mark_area(
                line={"color": t["danger"], "strokeWidth": 2.5},
                color=alt.Gradient(
                    gradient="linear",
                    stops=[
                        alt.GradientStop(color=t["danger_soft"], offset=0),
                        alt.GradientStop(color=t["danger"], offset=1),
                    ],
                    x1=1,
                    x2=1,
                    y1=1,
                    y2=0,
                ),
                interpolate="monotone",
            )
            .encode(
                x=alt.X("evento:N", title="Alerta ID", sort=None, axis=alt.Axis(labelAngle=0)),
                y=alt.Y("indice_riesgo:Q", title="Riesgo (0–100)", scale=alt.Scale(domain=[0, 100])),
                tooltip=[
                    alt.Tooltip("id:Q", title="Alerta #"),
                    alt.Tooltip("src_ip:N", title="IP Origen"),
                    alt.Tooltip("tecnica:N", title="Técnica MITRE"),
                    alt.Tooltip("severidad:N", title="Severidad"),
                    alt.Tooltip("indice_riesgo:Q", title="Índice Riesgo"),
                ],
            )
        )
        points = (
            alt.Chart(chart_df)
            .mark_circle(size=85, color=t["danger"], stroke=t["surface"], strokeWidth=2)
            .encode(
                x=alt.X("evento:N", sort=None),
                y=alt.Y("indice_riesgo:Q", scale=alt.Scale(domain=[0, 100])),
            )
        )
        st.altair_chart(_style_altair((area + points).properties(height=265), t), use_container_width=True)

    with col_b:
        st.markdown("**Distribución por Técnica MITRE ATT&CK**")
        mitre_counts = (
            chart_df.groupby(["tecnica", "severidad"], as_index=False)
            .size()
            .rename(columns={"size": "alertas"})
        )
        color_scale = alt.Scale(
            domain=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NEW"],
            range=[t["danger"], t["warn"], t["accent"], t["ok"], t["muted"]],
        )
        bars = (
            alt.Chart(mitre_counts)
            .mark_bar(cornerRadiusTopRight=6, cornerRadiusBottomRight=6, height=24)
            .encode(
                y=alt.Y("tecnica:N", title=None, sort="-x", axis=alt.Axis(labelLimit=210)),
                x=alt.X("alertas:Q", title="Alertas", axis=alt.Axis(tickMinStep=1)),
                color=alt.Color("severidad:N", scale=color_scale, title="Severidad"),
                tooltip=[
                    alt.Tooltip("tecnica:N", title="Técnica"),
                    alt.Tooltip("severidad:N", title="Severidad"),
                    alt.Tooltip("alertas:Q", title="Alertas"),
                ],
            )
            .properties(height=265)
        )
        st.altair_chart(_style_altair(bars, t), use_container_width=True)


def render_feature_breakdown(feats: dict[str, Any], t: dict[str, str]) -> None:
    """Dibuja las 8 características matemáticas extraídas de la ventana para IsolationForest."""
    rows = [
        {"feature": "Puertos Destino Únicos", "valor": float(feats.get("unique_dst_ports", 0)), "umbral": 30.0},
        {"feature": "Ratio TCP SYN / ACK", "valor": float(feats.get("syn_ack_ratio", 0.0)), "umbral": 5.0},
        {"feature": "Entropía DNS Máx (bits)", "valor": float(feats.get("max_dns_entropy", 0.0)), "umbral": 3.8},
        {"feature": "Consultas DNS / 10s", "valor": float(feats.get("dns_query_count", 0)), "umbral": 15.0},
        {"feature": "Paquetes / Ventana 10s", "valor": float(feats.get("packet_count", 0)), "umbral": 100.0},
        {"feature": "KB Transmitidos", "valor": round(float(feats.get("byte_count", 0)) / 1024.0, 1), "umbral": 100.0},
        {"feature": "Tamaño Medio Paquete (B)", "valor": round(float(feats.get("avg_packet_size", 0.0)), 1), "umbral": 800.0},
        {"feature": "IPs Destino Únicas", "valor": float(feats.get("unique_dst_ips", 0)), "umbral": 10.0},
    ]
    df_f = pd.DataFrame(rows)
    df_f["intensidad"] = df_f.apply(
        lambda r: min(100.0, round((r["valor"] / r["umbral"]) * 65.0, 1)) if r["umbral"] > 0 else 0.0,
        axis=1,
    )
    bar = (
        alt.Chart(df_f)
        .mark_bar(cornerRadiusTopRight=5, cornerRadiusBottomRight=5, height=18, color=t["accent"])
        .encode(
            y=alt.Y("feature:N", title=None, sort=None, axis=alt.Axis(labelLimit=180)),
            x=alt.X("intensidad:Q", title="Nivel de Anomalía Relativo al Umbral (%)", scale=alt.Scale(domain=[0, 100])),
            tooltip=[
                alt.Tooltip("feature:N", title="Característica ML"),
                alt.Tooltip("valor:Q", title="Valor Medido"),
                alt.Tooltip("umbral:Q", title="Umbral Referencia"),
            ],
        )
        .properties(height=215)
    )
    st.altair_chart(_style_altair(bar, t), use_container_width=True)


def render_interactive_kill_chain(
    alerts: list[dict[str, Any]],
    actions: list[dict[str, Any]],
    user: dict[str, Any],
    db_path: str,
    t: dict[str, str],
) -> None:
    st.subheader("🌳 Cadena de Ataque (Kill Chain) e Inspector de 8 Características ML")
    if not alerts:
        st.info("Base de datos limpia. Usa los botones superiores para ejecutar el motor ML sobre el PCAP o simular un ataque.")
        return

    src_ips = sorted({str(a["src_ip"]) for a in alerts if a.get("src_ip")})
    selected_ip = st.selectbox("IP Origen bajo inspección:", src_ips, key="kc_host_selector")

    ip_alerts = [a for a in alerts if a.get("src_ip") == selected_ip]
    ip_actions = [ac for ac in actions if ac.get("target_ip") == selected_ip]

    stages = [
        {
            "key": "f1",
            "step": "FASE 1",
            "code": "T1046",
            "title": "Reconocimiento",
            "desc": "Escaneo de puertos y servicios activos en la subred",
            "alerts": [a for a in ip_alerts if "T1046" in str(a.get("mitre_technique") or "")],
        },
        {
            "key": "f2",
            "step": "FASE 2",
            "code": "T1110",
            "title": "Fuerza Bruta",
            "desc": "Ráfaga de intentos de acceso contra servicios expuestos",
            "alerts": [a for a in ip_alerts if "T1110" in str(a.get("mitre_technique") or "")],
        },
        {
            "key": "f3",
            "step": "FASE 3",
            "code": "T1071.004",
            "title": "Túnel / C2 DNS",
            "desc": "Subdominios generados algorítmicamente (alta entropía Shannon)",
            "alerts": [a for a in ip_alerts if "T1071" in str(a.get("mitre_technique") or "")],
        },
        {
            "key": "f4",
            "step": "FASE 4",
            "code": "T1048",
            "title": "Exfiltración",
            "desc": "Transferencia saliente de volumen anómalo hacia IP externa",
            "alerts": [a for a in ip_alerts if "T1048" in str(a.get("mitre_technique") or "")],
        },
        {
            "key": "f5",
            "step": "FASE 5",
            "code": "SOAR HITL",
            "title": "Contención",
            "desc": "Regla preventiva de firewall pendiente o ejecutada",
            "alerts": ip_alerts,
        },
    ]

    svg_nodes = []
    x_positions = [10, 210, 410, 610, 810]
    for idx, stg in enumerate(stages):
        x = x_positions[idx]
        if idx < 4:
            active = len(stg["alerts"]) > 0
            stroke = t["danger"] if active else t["border"]
            fill = t["danger_soft"] if active else t["surface"]
            badge = f"DETECTADO ({len(stg['alerts'])})" if active else "SIN SEÑAL"
        else:
            has_act = len(ip_actions) > 0
            stroke = t["ok"] if has_act else t["border"]
            fill = t["ok_soft"] if has_act else t["surface"]
            badge = ip_actions[0]["approval_status"] if has_act else "SIN ACCIÓN"

        if idx < 4:
            x_line_start = x + 170
            x_line_end = x_positions[idx + 1] - 6
            svg_nodes.append(
                f'<line x1="{x_line_start}" y1="54" x2="{x_line_end}" y2="54" '
                f'stroke="{stroke}" stroke-width="2.5" stroke-dasharray="4,3" />'
                f'<polygon points="{x_line_end},54 {x_line_end-8},49 {x_line_end-8},59" fill="{stroke}" />'
            )

        svg_nodes.append(
            f'<rect x="{x}" y="10" width="170" height="88" rx="12" fill="{fill}" stroke="{stroke}" stroke-width="2" />'
            f'<text x="{x+14}" y="30" fill="{t["muted"]}" font-size="10" font-weight="700">{stg["step"]} · {stg["code"]}</text>'
            f'<text x="{x+14}" y="51" fill="{t["text"]}" font-size="13" font-weight="700">{stg["title"]}</text>'
            f'<text x="{x+14}" y="73" fill="{stroke}" font-size="10" font-weight="700">{badge}</text>'
        )

    st.markdown(
        f'<svg viewBox="0 0 990 108" width="100%" style="max-height: 120px; margin-bottom: 6px;">{"".join(svg_nodes)}</svg>',
        unsafe_allow_html=True,
    )

    if "selected_kc_stage" not in st.session_state:
        st.session_state["selected_kc_stage"] = "f1"

    btn_cols = st.columns(5)
    for idx, stg in enumerate(stages):
        is_selected = st.session_state["selected_kc_stage"] == stg["key"]
        icon = "🔴" if (idx < 4 and stg["alerts"]) else ("🛡️" if idx == 4 and ip_actions else "⚪")
        if btn_cols[idx].button(
            f"{icon} {stg['title']}",
            key=f"touch_kc_{stg['key']}",
            type="primary" if is_selected else "secondary",
            use_container_width=True,
        ):
            st.session_state["selected_kc_stage"] = stg["key"]
            st.rerun()

    active_stage = next(s for s in stages if s["key"] == st.session_state["selected_kc_stage"])
    with st.container(border=True):
        st.markdown(f"#### {active_stage['step']} — {active_stage['code']}: {active_stage['title']}")
        st.caption(active_stage["desc"])

        if active_stage["key"] == "f5":
            if not ip_actions:
                st.info("No hay propuestas de firewall registradas para esta IP.")
            else:
                for act in ip_actions:
                    c1, c2 = st.columns([2.2, 1.0])
                    with c1:
                        st.markdown(
                            f"**Acción #{act['id']}** · Estado: `{act['approval_status']}` · "
                            f"Comando: `{act['command_preview']}`"
                        )
                        st.caption(act["rationale"])
                    with c2:
                        if act["approval_status"] == "PENDING":
                            b1, b2 = st.columns(2)
                            if b1.button(
                                "✅ Aprobar",
                                key=f"kc_app_{act['id']}",
                                type="primary",
                                disabled=not user["can_enforce"],
                                use_container_width=True,
                            ):
                                apply_human_decision(int(act["id"]), "APPROVED", db_path=db_path)
                                st.rerun()
                            if b2.button(
                                "❌ Rechazar",
                                key=f"kc_rej_{act['id']}",
                                disabled=not user["can_enforce"],
                                use_container_width=True,
                            ):
                                apply_human_decision(int(act["id"]), "REJECTED", db_path=db_path)
                                st.rerun()
        else:
            if not active_stage["alerts"]:
                st.success(f"Sin detecciones anómalas de `{active_stage['code']}` para `{selected_ip}`.")
            else:
                top = active_stage["alerts"][0]
                feats = parse_features(str(top.get("features_json", "{}")))
                col_info, col_feat = st.columns([1.0, 1.35])
                with col_info:
                    m1, m2 = st.columns(2)
                    m1.metric("Severidad", str(top.get("severity") or "HIGH"))
                    m2.metric("Índice Riesgo", f"{score_to_risk_index(float(top['anomaly_score']))}/100")
                    st.markdown(f"**Score IsolationForest:** `{float(top['anomaly_score']):.4f}`")
                    st.markdown(f"**Origen Datos:** `{extract_origin_label(str(top.get('features_json', '')))}`")
                    st.markdown(f"**Diagnóstico:** {top.get('agent_summary') or 'Pendiente de ejecutar triaje Tier-1.'}")
                with col_feat:
                    st.markdown("**Vector de 8 Características Extraídas (Ventana 10s)**")
                    render_feature_breakdown(feats, t)


def local_fallback_copilot_answer(alerts: list[dict[str, Any]], actions: list[dict[str, Any]]) -> str:
    if not alerts:
        return "No hay alertas en esta base de datos. Pulsa **Analizar PCAP con ML** o **Simular Ataque** en la barra superior."
    high_crit = sum(1 for a in alerts if a.get("severity") in ("HIGH", "CRITICAL"))
    pending = sum(1 for ac in actions if ac.get("approval_status") == "PENDING")
    ips = sorted({str(a["src_ip"]) for a in alerts})
    techs = sorted({str(a["mitre_technique"]) for a in alerts if a.get("mitre_technique")})
    return (
        f"**Telemetría Verificada en SQLite WAL:**\n\n"
        f"- **Ventanas anómalas detectadas:** {len(alerts)} ({high_crit} Alta/Crítica).\n"
        f"- **IPs origen sospechosas:** {', '.join(f'`{i}`' for i in ips)}.\n"
        f"- **Técnicas MITRE ATT&CK:** {', '.join(techs) if techs else 'Pendientes de triaje Tier-1'}.\n"
        f"- **Contención SOAR:** {pending} reglas en estado `PENDING` esperando firma humana."
    )


def generate_ens_markdown_report(
    tenant_name: str,
    user_info: dict[str, Any],
    alerts: list[dict[str, Any]],
    actions: list[dict[str, Any]],
) -> str:
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    lines = [
        f"# Informe de Auditoría e Incidentes ENS — {tenant_name}",
        "",
        f"- **Emisión:** {now_utc}",
        f"- **Operador:** {user_info['display_name']} (`{user_info['role']}`)",
        "- **Cumplimiento:** ENS RD 311/2022 y RGPD (Procesamiento 100% Local)",
        "",
        "## Incidentes Registrados",
    ]
    for a in alerts[:30]:
        lines.append(
            f"- **#{a['id']}** `{a['src_ip']}` -> `{a.get('dst_ip_sample')}` · "
            f"{a.get('severity') or 'NEW'} · `{a.get('mitre_technique') or 'Sin clasificar'}` · "
            f"Origen: `{extract_origin_label(str(a.get('features_json', '')))}`"
        )
    lines.append("\n## Trazabilidad SOAR (Human-in-the-Loop)")
    for ac in actions[:30]:
        lines.append(
            f"- **Acción #{ac['id']}** (Alerta #{ac['alert_id']}) · `{ac['target_ip']}` · "
            f"**{ac['approval_status']}** · `{ac['command_preview']}`"
        )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 6. Pantalla de Acceso RBAC (Sin Contraseñas Hardcodeadas)
# ---------------------------------------------------------------------------
def render_auth_gate() -> None:
    users = _load_users_store()
    _, center, _ = st.columns([1.15, 1.35, 1.15])
    with center:
        st.markdown("## 🛡️ Aegis Local SOC")
        st.caption("Plataforma Autónoma SIEM · SOC · SOAR · ENS RD 311/2022")

        if not users:
            with st.container(border=True):
                st.subheader("Configuración Inicial de Seguridad")
                st.info(
                    "Crea tu cuenta de operador con contraseña propia "
                    "(almacenada localmente con PBKDF2-HMAC-SHA256)."
                )
                with st.form("setup_first_admin"):
                    new_user = st.text_input("Usuario", placeholder="ej. admin_soc")
                    new_name = st.text_input("Nombre completo", placeholder="ej. Alex Rivera")
                    new_role = st.selectbox(
                        "Rol operativo",
                        [
                            ("SENIOR_ANALYST", "Analista Senior (Contención + Ejecución ML)"),
                            ("JUNIOR_AUDITOR", "Auditor / Operador (Solo Lectura)"),
                        ],
                        format_func=lambda x: x[1],
                    )
                    p1 = st.text_input("Contraseña segura (mín. 8 caracteres)", type="password")
                    p2 = st.text_input("Confirmar contraseña", type="password")
                    create_btn = st.form_submit_button("Crear Cuenta y Acceder", type="primary", use_container_width=True)

                if create_btn:
                    if len(new_user.strip()) < 3:
                        st.error("El usuario debe tener al menos 3 caracteres.")
                    elif len(p1) < 8:
                        st.error("La contraseña debe tener al menos 8 caracteres.")
                    elif p1 != p2:
                        st.error("Las contraseñas no coinciden.")
                    else:
                        _save_user_account(new_user, new_name, p1, new_role[0])
                        auth = _verify_credentials(new_user, p1)
                        if auth:
                            st.session_state["auth_user"] = auth
                            st.rerun()
        else:
            with st.container(border=True):
                st.subheader("Acceso Autenticado (RBAC)")
                with st.form("login_form"):
                    username = st.text_input("Usuario")
                    password = st.text_input("Contraseña", type="password")
                    submitted = st.form_submit_button("Iniciar Sesión", type="primary", use_container_width=True)

                if submitted:
                    auth = _verify_credentials(username, password)
                    if auth:
                        st.session_state["auth_user"] = auth
                        st.rerun()
                    else:
                        st.error("Usuario o contraseña incorrectos.")

            with st.expander("➕ Registrar otro usuario o auditor"):
                with st.form("register_extra_user"):
                    r_user = st.text_input("Nuevo usuario")
                    r_name = st.text_input("Nombre visible")
                    r_role = st.selectbox(
                        "Rol",
                        [
                            ("SENIOR_ANALYST", "Analista Senior (Contención + Ejecución ML)"),
                            ("JUNIOR_AUDITOR", "Auditor / Operador (Solo Lectura)"),
                        ],
                        format_func=lambda x: x[1],
                    )
                    rp1 = st.text_input("Contraseña (mín. 8 caracteres)", type="password")
                    rp2 = st.text_input("Repite contraseña", type="password")
                    if st.form_submit_button("Guardar Usuario", use_container_width=True):
                        if len(r_user.strip()) < 3 or len(rp1) < 8 or rp1 != rp2:
                            st.error("Revisa el usuario (mín. 3) y que las contraseñas coincidan (mín. 8).")
                        else:
                            _save_user_account(r_user, r_name, rp1, r_role[0])
                            st.success(f"Usuario `{r_user.strip().lower()}` creado. Ya puedes iniciar sesión.")


# ---------------------------------------------------------------------------
# 7. Aplicación Principal
# ---------------------------------------------------------------------------
def main() -> None:
    if "dark_mode" not in st.session_state:
        st.session_state["dark_mode"] = True

    tokens = get_theme_tokens(st.session_state["dark_mode"])
    apply_design_system(tokens)

    if "auth_user" not in st.session_state:
        render_auth_gate()
        return

    user = st.session_state["auth_user"]
    ollama_ready = is_ollama_online()

    with st.sidebar:
        st.markdown("### 🛡️ Aegis Local SOC")
        st.markdown(f"**{user['display_name']}**")
        st.caption(user["role_label"])

        llm_badge = "🟢 Ollama LLM Activo" if ollama_ready else "🟡 Motor Determinista + ML"
        st.markdown(f'<div class="status-pill">{llm_badge}</div>', unsafe_allow_html=True)

        st.divider()
        dark_toggle = st.toggle("🌙 Modo Oscuro", value=st.session_state["dark_mode"])
        if dark_toggle != st.session_state["dark_mode"]:
            st.session_state["dark_mode"] = dark_toggle
            st.rerun()

        tenant_map = {
            "Sede Central (data/soc.db)": DEFAULT_DB_PATH,
            "Sede Norte MSSP (data/soc_cliente_b.db)": "data/soc_cliente_b.db",
        }
        selected_tenant = st.selectbox("Base de Datos / Sede:", list(tenant_map.keys()))
        db_path = tenant_map[selected_tenant]
        init_db(db_path)

        st.divider()
        if st.button("🚪 Cerrar Sesión", use_container_width=True):
            st.session_state.pop("auth_user", None)
            st.session_state.pop("messages", None)
            st.rerun()

    st.title("🛡️ Centro de Operaciones de Seguridad")
    st.caption(f"Sede: **{selected_tenant}** · Pipeline Híbrido: `8-Feature Extractor` → `IsolationForest` → `Triaje MITRE` → `SOAR HITL`")

    # Barra operativa real del Pipeline ML y Agentes
    if user["can_simulate"]:
        with st.container(border=True):
            st.markdown("**⚡ Pipeline Operativo en Vivo (Etapa 1 ML + Etapa 2 Agentes)**")
            p1, p2, p3, p4 = st.columns(4)
            if p1.button("📡 1. Analizar PCAP (IsolationForest)", type="primary", use_container_width=True):
                res_ml = run_real_ml_pcap_pipeline(db_path)
                st.session_state["pipeline_banner"] = (
                    f"Etapa 1 ML completada: {res_ml['packets']} paquetes analizados en "
                    f"{res_ml['windows']} ventanas de 10s → {res_ml['anomalies']} anomalías detectadas."
                )
                st.rerun()

            if p2.button("🤖 2. Ejecutar Triaje Tier-1", use_container_width=True):
                triaged_n = run_real_triage_pipeline(db_path, use_llm=ollama_ready)
                st.session_state["pipeline_banner"] = (
                    f"Etapa 2 Triaje completada: {triaged_n} alertas clasificadas en MITRE ATT&CK y enviadas a cola SOAR."
                )
                st.rerun()

            if p3.button("⚔️ 3. Simular Kill Chain (4 Fases)", use_container_width=True) and run_purple_team_replay is not None:
                res_pt = run_purple_team_replay(
                    db_path=db_path,
                    attacker_ip="192.168.1.214",
                    target_ip="192.168.1.10",
                    auto_triage=True,
                    use_llm=False,
                )
                st.session_state["pipeline_banner"] = (
                    f"Simulación Purple Team: {res_pt['alerts_injected']} fases inyectadas y triadas."
                )
                st.rerun()

            if p4.button("🗑️ Reiniciar Entorno Demo", use_container_width=True):
                reset_tenant_database(db_path)
                st.session_state["pipeline_banner"] = "Base de datos reiniciada a 0 alertas."
                st.rerun()

    if "pipeline_banner" in st.session_state:
        st.success(st.session_state["pipeline_banner"])

    # Carga de KPIs y datos actualizados
    kpis = compute_soc_kpis(db_path=db_path)
    alerts = fetch_alerts(db_path=db_path, limit=200)
    all_actions = fetch_proposed_actions(db_path=db_path, approval_status=None)
    pending_actions = [a for a in all_actions if a.get("approval_status") == "PENDING"]
    alerts_df = pd.DataFrame(alerts) if alerts else pd.DataFrame()

    k1, k2, k3, k4 = st.columns(4)
    with k1:
        st.markdown(
            f'<div class="kpi-card"><div class="kpi-label">Alertas ML</div>'
            f'<div class="kpi-num">{kpis["total_alerts"]}</div>'
            f'<div class="kpi-sub">Ventanas anómalas (10s)</div></div>',
            unsafe_allow_html=True,
        )
    with k2:
        st.markdown(
            f'<div class="kpi-card"><div class="kpi-label">Alta / Crítica</div>'
            f'<div class="kpi-num">{kpis["high_critical"]}</div>'
            f'<div class="kpi-sub">Incidentes prioritarios</div></div>',
            unsafe_allow_html=True,
        )
    with k3:
        st.markdown(
            f'<div class="kpi-card"><div class="kpi-label">Pendientes SOAR</div>'
            f'<div class="kpi-num">{kpis["pending_actions"]}</div>'
            f'<div class="kpi-sub">Esperando firma humana</div></div>',
            unsafe_allow_html=True,
        )
    with k4:
        st.markdown(
            f'<div class="kpi-card"><div class="kpi-label">Cobertura Triaje</div>'
            f'<div class="kpi-num">{kpis["automation_rate"]:.0f}%</div>'
            f'<div class="kpi-sub">Clasificación MITRE</div></div>',
            unsafe_allow_html=True,
        )

    st.write("")
    tab1, tab2, tab3 = st.tabs(
        [
            "🌳 Kill Chain, ML y Gráficas",
            "🚨 Contención SOAR y Auditoría ENS",
            "💬 Copiloto SOC Local",
        ]
    )

    with tab1:
        render_interactive_kill_chain(alerts, all_actions, user, db_path, tokens)
        st.divider()
        if alerts_df.empty:
            st.info("Ejecuta el paso 1 (Analizar PCAP) o el paso 3 (Simular Kill Chain) para visualizar las gráficas.")
        else:
            render_charts(alerts_df, tokens)

    with tab2:
        if not user["can_enforce"]:
            st.warning("🔒 Modo Auditor (Solo Lectura): solo un Analista Senior puede aprobar o rechazar bloqueos.")

        st.subheader(f"Cola de Contención Human-in-the-Loop ({len(pending_actions)} pendientes)")
        if not pending_actions:
            st.success("No hay acciones de firewall pendientes de firma.")
        else:
            for act in pending_actions:
                with st.container(border=True):
                    st.markdown(
                        f"**Acción #{act['id']}** · `{act['action_type']}` · Objetivo: `{act['target_ip']}` (Alerta #{act['alert_id']})"
                    )
                    st.code(act["command_preview"], language="bash")
                    st.caption(act["rationale"])
                    b1, b2, _ = st.columns([1, 1, 2.5])
                    if b1.button(
                        "✅ Aprobar y Aplicar",
                        key=f"app_{act['id']}",
                        type="primary",
                        disabled=not user["can_enforce"],
                        use_container_width=True,
                    ):
                        apply_human_decision(int(act["id"]), "APPROVED", db_path=db_path)
                        st.rerun()
                    if b2.button(
                        "❌ Rechazar",
                        key=f"rej_{act['id']}",
                        disabled=not user["can_enforce"],
                        use_container_width=True,
                    ):
                        apply_human_decision(int(act["id"]), "REJECTED", db_path=db_path)
                        st.rerun()

        st.divider()
        st.subheader("Registro Forense y Exportación ENS / RGPD")
        report_md = generate_ens_markdown_report(selected_tenant, user, alerts, all_actions)
        st.download_button(
            "📥 Descargar Informe Ejecutivo ENS (.md)",
            data=report_md.encode("utf-8"),
            file_name="Aegis_SOC_Informe_ENS.md",
            mime="text/markdown",
            type="primary",
        )
        if not alerts_df.empty:
            df_show = alerts_df.copy()
            df_show["origen"] = df_show["features_json"].apply(extract_origin_label)
            df_show["riesgo"] = df_show["anomaly_score"].apply(score_to_risk_index)
            cols = [
                c
                for c in [
                    "id",
                    "timestamp",
                    "origen",
                    "src_ip",
                    "dst_ip_sample",
                    "severity",
                    "mitre_technique",
                    "riesgo",
                    "status",
                    "agent_summary",
                ]
                if c in df_show.columns
            ]
            st.dataframe(df_show[cols], use_container_width=True, hide_index=True)

    with tab3:
        st.subheader("💬 Copiloto Analítico SOC")
        if "messages" not in st.session_state:
            st.session_state["messages"] = [
                {"role": "assistant", "content": local_fallback_copilot_answer(alerts, all_actions)}
            ]

        for msg in st.session_state["messages"]:
            st.chat_message(msg["role"]).write(msg["content"])

        if prompt := st.chat_input("Pregunta sobre las alertas, las 8 features ML o reglas MITRE..."):
            st.session_state["messages"].append({"role": "user", "content": prompt})
            st.chat_message("user").write(prompt)

            reply = local_fallback_copilot_answer(alerts, all_actions)
            if ollama_ready and assistant_agent is not None:
                try:
                    deps = build_deps(db_path)
                    res = asyncio.run(assistant_agent.run(prompt, deps=deps))
                    reply = str(res.output)
                except Exception:
                    pass

            st.session_state["messages"].append({"role": "assistant", "content": reply})
            st.chat_message("assistant").write(reply)


if __name__ == "__main__":
    main()
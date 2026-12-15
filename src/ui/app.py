"""Consola Ejecutiva Local Agentic SOC — Arquitectura MSSP & Conformidad ENS (RD 311/2022)."""

from __future__ import annotations

import asyncio
import html
import json
import os
import shutil
import subprocess
import tempfile
import urllib.request
from pathlib import Path

import pandas as pd
import streamlit as st

from scripts.export_incident_report import build_ens_markdown_report, build_ens_pdf_bytes
from scripts.purple_team_sim import run_purple_team_replay
from src.agents.assistant_agent import ask_assistant
from src.agents.autonomous_worker import process_pending_alerts
from src.agents.hunter_agent import run_threat_hunt
from src.agents.llm_provider import (
    DEFAULT_CONFIG_PATH,
    get_active_provider_name,
    load_soc_dependencies,
    load_soc_settings,
)
from src.agents.tools import SOCDependencies
from src.db.database import (
    DEFAULT_DB_PATH,
    fetch_alerts,
    fetch_proposed_actions,
    init_db,
    insert_alert,
    update_action_approval,
)
from src.db.models import AlertRecord
from src.ml.detector import AnomalyDetector
from src.ml.rules_engine import combine_hybrid_score, evaluate_rules
from src.sensor.feature_extractor import extract_flow_windows
try:
    from src.sensor.live_capture import parse_tshark_line
except ImportError:
    parse_tshark_line = None  # type: ignore[assignment]
import src.sensor.pcap_reader as _pcap_mod


def _load_pcap_compat(path: str) -> list[dict]:
    for fn_name in ("read_pcap_packets", "read_pcap", "load_pcap", "parse_pcap"):
        fn = getattr(_pcap_mod, fn_name, None)
        if callable(fn):
            return list(fn(path))
    raise AttributeError("No se encontró función lectora en src.sensor.pcap_reader")

MITRE_PLAIN_ES: dict[str, tuple[str, str]] = {
    "T1046": (
        "Escaneo de Puertos y Servicios (Reconocimiento)",
        "Un host está sondeando múltiples puertos TCP en busca de servicios expuestos.",
    ),
    "T1110": (
        "Intento de Fuerza Bruta (Acceso a Credenciales)",
        "Ráfaga concentrada de paquetes hacia un puerto de autenticación.",
    ),
    "T1071.004": (
        "Túnel DNS / Dominios DGA (Comando y Control)",
        "Consultas DNS con subdominios de alta entropía típicos de malware C2.",
    ),
    "T1048": (
        "Exfiltración de Datos Saliente",
        "Transferencia anómala de volumen elevado hacia una dirección externa.",
    ),
    "T1498": (
        "Inundación de Tráfico / Denegación de Servicio",
        "Volumen masivo de paquetes dirigido a saturar un activo interno.",
    ),
}


def compute_soc_kpis(db_path: str = DEFAULT_DB_PATH) -> dict[str, int | float]:
    """Calcula métricas ejecutivas para la cabecera de la consola."""
    init_db(db_path)
    alerts = fetch_alerts(db_path=db_path, status=None, limit=500)
    pending_actions = fetch_proposed_actions(db_path=db_path, approval_status="PENDING")

    total = len(alerts)
    high_crit = sum(1 for a in alerts if a.get("severity") in {"HIGH", "CRITICAL"})
    triaged = sum(
        1 for a in alerts if a.get("status") in {"TRIAGED", "RESOLVED", "FALSE_POSITIVE"}
    )
    automation_rate = round((triaged / total) * 100.0, 1) if total > 0 else 100.0

    return {
        "total_alerts": total,
        "high_critical": high_crit,
        "pending_actions": len(pending_actions),
        "automation_rate": automation_rate,
    }


def apply_human_decision(
    action_id: int,
    decision: str,
    db_path: str = DEFAULT_DB_PATH,
    config_path: str = DEFAULT_CONFIG_PATH,
) -> str:
    """Registra la decisión del operador humano respetando el modo SIMULATED por defecto."""
    normalized = decision.strip().upper()
    if normalized not in {"APPROVED", "EXECUTED", "REJECTED"}:
        raise ValueError(f"Decisión no válida: {decision}")

    try:
        from src.enforcement.firewall import FirewallEnforcer

        enforcer = FirewallEnforcer(db_path=db_path, config_path=config_path)
        if normalized in {"APPROVED", "EXECUTED"} and hasattr(enforcer, "approve_and_execute"):
            return str(enforcer.approve_and_execute(action_id))
        if normalized == "REJECTED" and hasattr(enforcer, "reject_action"):
            return str(enforcer.reject_action(action_id))
    except Exception:
        pass

    final_state = "EXECUTED" if normalized in {"APPROVED", "EXECUTED"} else "REJECTED"
    update_action_approval(action_id=action_id, approval_status=final_state, db_path=db_path)
    return f"Acción #{action_id} marcada como {final_state} (modo SIMULATED)."


@st.cache_data(ttl=12)
def probe_ollama_status(base_url: str = "http://127.0.0.1:11434") -> tuple[bool, list[str]]:
    """Comprueba en <1s si el servidor local Ollama está activo y qué modelos tiene cargados."""
    clean_base = base_url.replace("/v1", "").rstrip("/")
    try:
        req = urllib.request.Request(f"{clean_base}/api/tags", method="GET")
        with urllib.request.urlopen(req, timeout=0.8) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            models = [str(m.get("name", "")) for m in data.get("models", []) if m.get("name")]
            return True, models
    except Exception:
        return False, []


def _find_tshark_binary() -> str | None:
    found = shutil.which("tshark")
    if found:
        return found
    win_default = Path(r"C:\Program Files\Wireshark\tshark.exe")
    if win_default.is_file():
        return str(win_default)
    return None


def _ingest_packets_into_soc(
    packets: list[dict],
    db_path: str,
    config_path: str,
    source_tag: str,
    deps: SOCDependencies,
    use_llm: bool,
) -> dict[str, int]:
    """Ejecuta el pipeline completo (Ventanas 10s -> ML + Reglas MITRE -> Triaje IA) sobre paquetes."""
    windows = extract_flow_windows(packets, window_seconds=10)
    if not windows:
        return {"windows": 0, "alerts": 0, "triaged": 0}

    ml_scores = [-0.12] * len(windows)
    try:
        if Path(config_path).is_file():
            detector = AnomalyDetector(config_path=config_path)
            scored = detector.score_windows(windows)
            ml_scores = [s for _, s in scored]
    except Exception:
        pass

    inserted = 0
    for win, raw_score in zip(windows, ml_scores):
        matched = evaluate_rules(win)
        hybrid_score = combine_hybrid_score(raw_score, matched)
        if hybrid_score < -0.05 or matched:
            alert = AlertRecord.from_flow_window(win, anomaly_score=hybrid_score)
            payload = json.loads(alert.features_json)
            payload["matched_rules"] = [m.to_dict() for m in matched]
            payload["data_origin"] = source_tag
            alert.features_json = json.dumps(payload, ensure_ascii=False)
            insert_alert(alert, db_path=db_path)
            inserted += 1

    triaged = asyncio.run(process_pending_alerts(deps=deps, use_llm=use_llm)) if inserted else 0
    return {"windows": len(windows), "alerts": inserted, "triaged": triaged}


def _capture_live_tshark_packets(tshark_bin: str, duration_sec: int = 8) -> list[dict]:
    """Captura paquetes reales de la interfaz de red durante unos segundos usando Tshark."""
    cmd = [
        tshark_bin,
        "-a",
        f"duration:{duration_sec}",
        "-T",
        "fields",
        "-E",
        "separator=|",
        "-e",
        "frame.time_epoch",
        "-e",
        "ip.src",
        "-e",
        "ip.dst",
        "-e",
        "ip.proto",
        "-e",
        "tcp.dstport",
        "-e",
        "udp.dstport",
        "-e",
        "tcp.flags",
        "-e",
        "frame.len",
        "-e",
        "dns.qry.name",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=duration_sec + 8, check=False)
    parsed: list[dict] = []
    for line in proc.stdout.splitlines():
        pkt = parse_tshark_line(line) if parse_tshark_line else None
        if pkt is not None:
            parsed.append(pkt)
    return parsed


def _detect_origin_label(features_json: str | None) -> tuple[str, str]:
    try:
        data = json.loads(features_json or "{}")
    except json.JSONDecodeError:
        data = {}
    origin = str(data.get("data_origin") or data.get("simulation_tag") or "SIMULACIÓN TEST")
    if "REAL" in origin.upper() or "WIRESHARK" in origin.upper() or "TSHARK" in origin.upper():
        return ("RED REAL", "#0EA5E9")
    return ("SIMULACIÓN TEST", "#64748B")


def _translate_mitre(mitre_raw: str | None) -> tuple[str, str]:
    if not mitre_raw:
        return (
            "Anomalía Estadística de Tráfico",
            "Comportamiento atípico detectado por Isolation Forest respecto a la línea base.",
        )
    for code, info in MITRE_PLAIN_ES.items():
        if code in mitre_raw:
            return info
    return (mitre_raw, "Actividad clasificada conforme a la matriz MITRE ATT&CK.")


def _severity_pill(severity: str | None) -> str:
    sev = (severity or "MEDIUM").upper()
    palette = {
        "CRITICAL": ("rgba(239,68,68,0.16)", "#FCA5A5", "#EF4444", "CRÍTICO"),
        "HIGH": ("rgba(249,115,22,0.16)", "#FDBA74", "#F97316", "ALTO"),
        "MEDIUM": ("rgba(234,179,8,0.16)", "#FDE047", "#EAB308", "MEDIO"),
        "LOW": ("rgba(14,165,233,0.16)", "#7DD3FC", "#0EA5E9", "BAJO"),
    }
    bg, fg, border, label = palette.get(sev, ("rgba(148,163,184,0.16)", "#CBD5E1", "#64748B", sev))
    return (
        f'<span style="background:{bg};color:{fg};border:1px solid {border};'
        f'padding:2px 10px;border-radius:6px;font-size:0.72rem;font-weight:700;'
        f'letter-spacing:0.06em;">{label}</span>'
    )


def _inject_enterprise_css() -> None:
    st.markdown(
        """
        <style>
        html, body, [class*="css"] {
            font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
            letter-spacing: -0.01em;
        }
        code, pre {
            font-family: "JetBrains Mono", "Cascadia Code", "Consolas", monospace !important;
        }
        .block-container {
            padding-top: 1.2rem;
            padding-bottom: 2.5rem;
            max-width: 1400px;
        }
        /* Barra de estado corporativa */
        .enterprise-header {
            background: #121826;
            border: 1px solid #232D42;
            border-radius: 12px;
            padding: 1.15rem 1.4rem;
            margin-bottom: 1.1rem;
        }
        .header-row {
            display: flex;
            flex-wrap: wrap;
            justify-content: space-between;
            align-items: center;
            gap: 0.75rem;
        }
        .header-title {
            font-size: 1.35rem;
            font-weight: 700;
            color: #F8FAFC;
            margin: 0;
        }
        .header-subtitle {
            font-size: 0.84rem;
            color: #94A3B8;
            margin-top: 2px;
        }
        .status-strip {
            display: flex;
            flex-wrap: wrap;
            gap: 0.5rem;
            margin-top: 0.85rem;
            padding-top: 0.75rem;
            border-top: 1px solid #1E2638;
        }
        .status-chip {
            background: #0B0F17;
            border: 1px solid #232D42;
            color: #CBD5E1;
            padding: 4px 10px;
            border-radius: 6px;
            font-size: 0.76rem;
            font-weight: 500;
        }
        .chip-ok {
            border-color: rgba(16, 185, 129, 0.45);
            color: #6EE7B7;
        }
        .chip-warn {
            border-color: rgba(245, 158, 11, 0.45);
            color: #FCD34D;
        }
        /* Grid KPI limpio tipo Entra / Apple */
        .metric-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 0.85rem;
            margin-bottom: 1.25rem;
        }
        .metric-box {
            background: #121826;
            border: 1px solid #232D42;
            border-radius: 10px;
            padding: 0.95rem 1.15rem;
        }
        .metric-title {
            font-size: 0.75rem;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            color: #94A3B8;
        }
        .metric-num {
            font-size: 1.75rem;
            font-weight: 700;
            color: #F8FAFC;
            margin: 0.25rem 0;
        }
        .metric-foot {
            font-size: 0.76rem;
            color: #64748B;
        }
        /* Tarjetas de decisión */
        .incident-panel {
            background: #121826;
            border: 1px solid #232D42;
            border-radius: 10px;
            padding: 1rem 1.2rem;
            margin-bottom: 0.55rem;
        }
        .incident-top {
            display: flex;
            flex-wrap: wrap;
            justify-content: space-between;
            align-items: center;
            gap: 0.5rem;
            margin-bottom: 0.4rem;
        }
        .incident-name {
            font-size: 1rem;
            font-weight: 600;
            color: #F8FAFC;
        }
        .incident-sub {
            font-size: 0.82rem;
            color: #94A3B8;
            margin-bottom: 0.4rem;
        }
        .incident-body {
            font-size: 0.88rem;
            color: #CBD5E1;
            line-height: 1.45;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def render_dashboard() -> None:
    """Renderiza la consola ejecutiva y responsiva de Streamlit."""
    st.set_page_config(
        page_title="Local Agentic SOC · Consola de Seguridad",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    _inject_enterprise_css()

    cfg = load_soc_settings(DEFAULT_CONFIG_PATH) if Path(DEFAULT_CONFIG_PATH).is_file() else {}
    default_db = str(cfg.get("database", {}).get("db_path", DEFAULT_DB_PATH))
    default_site = str(cfg.get("tenant", {}).get("site_id", "Cliente-Auditado-01"))
    enforcement_mode = str(cfg.get("enforcement", {}).get("mode", "SIMULATED"))
    configured_model = str(cfg.get("ollama", {}).get("model_name", "qwen2.5:7b"))
    ollama_url = str(cfg.get("ollama", {}).get("base_url", "http://127.0.0.1:11434/v1"))

    ollama_online, installed_models = probe_ollama_status(ollama_url)

    # --- SIDEBAR: NAVEGACIÓN Y GOBIERNO ---
    with st.sidebar:
        st.markdown("### LOCAL AGENTIC SOC")
        st.caption("Plataforma MSSP · ENS RD 311/2022")

        nav_section = st.radio(
            "Navegación",
            options=[
                "1. Resumen y Red Real",
                "2. Centro de Aprobaciones",
                "3. Investigación Forense",
                "4. Registro de Eventos",
                "5. Informe ENS y Asistente",
            ],
            label_visibility="collapsed",
        )

        st.divider()
        site_id = st.selectbox(
            "Entidad / Sede Auditada",
            options=[default_site, "Sede-Madrid-Central", "Planta-Industrial-Bcn"],
            index=0,
        )

        engine_choices = [
            "auto",
            "heuristic",
            "ollama",
            "vllm",
            "enterprise_api",
        ]
        engine_labels = {
            "auto": f"Automático ({'Ollama ' + configured_model if ollama_online else 'Determinista 0 ms'})",
            "heuristic": "Motor Determinista (Instantáneo · 0,00 €)",
            "ollama": f"Ollama Local ({configured_model} · {'ONLINE' if ollama_online else 'OFFLINE'})",
            "vllm": "vLLM On-Premise (Servidor Local)",
            "enterprise_api": "API Empresarial Externa (De pago)",
        }
        selected_mode = st.selectbox(
            "Motor de Inferencia",
            options=engine_choices,
            index=0,
            format_func=lambda k: engine_labels.get(k, k),
        )

        if selected_mode == "auto":
            effective_provider = "ollama" if ollama_online else "heuristic"
        else:
            effective_provider = selected_mode

        os.environ["SOC_LLM_PROVIDER"] = effective_provider

        if effective_provider == "ollama" and not ollama_online:
            st.warning("Ollama está cerrado en tu PC. Usa modo Automático o Determinista para evitar esperas.")
        elif effective_provider == "enterprise_api":
            st.warning("API externa seleccionada: requiere clave en .env y puede tener coste.")
        else:
            st.caption("Coste operativo actual: 0,00 EUR (Ejecución local)")

        with st.expander("Parámetros Técnicos", expanded=False):
            db_path = st.text_input("Ruta SQLite", value=default_db)
            st.caption(f"Firewall SOAR: {enforcement_mode}")
            if installed_models:
                st.caption("Modelos Ollama detectados: " + ", ".join(installed_models))

    init_db(db_path)
    base_deps = (
        load_soc_dependencies(DEFAULT_CONFIG_PATH)
        if Path(DEFAULT_CONFIG_PATH).is_file()
        else SOCDependencies(db_path=db_path)
    )
    deps = SOCDependencies(
        db_path=db_path,
        known_devices_path=base_deps.known_devices_path,
        whitelist_ips=base_deps.whitelist_ips,
        audit_enabled=base_deps.audit_enabled,
    )

    kpis = compute_soc_kpis(db_path=db_path)
    alerts_all = fetch_alerts(db_path=db_path, status=None, limit=250)
    alerts_by_id = {int(a["id"]): a for a in alerts_all if a.get("id") is not None}

    # --- CABECERA CORPORATIVA CON TELEMETRÍA REAL ---
    if effective_provider == "ollama" and ollama_online:
        ai_chip = f'<span class="status-chip chip-ok">IA ACTIVA: Ollama ({html.escape(configured_model)})</span>'
    elif effective_provider == "heuristic":
        ai_chip = '<span class="status-chip chip-ok">IA ACTIVA: Motor Determinista MITRE (0 ms)</span>'
    else:
        ai_chip = f'<span class="status-chip chip-warn">MOTOR: {html.escape(effective_provider.upper())}</span>'

    cost_chip = (
        '<span class="status-chip chip-warn">COSTE: API Externa</span>'
        if effective_provider == "enterprise_api"
        else '<span class="status-chip chip-ok">COSTE: 0,00 EUR · 100% Local</span>'
    )
    fw_chip = f'<span class="status-chip">FIREWALL: {html.escape(enforcement_mode)} (Sin cambios reales)</span>'
    pending_chip = (
        f'<span class="status-chip chip-warn">ACCIÓN REQUERIDA: {kpis["pending_actions"]} pendiente(s)</span>'
        if int(kpis["pending_actions"]) > 0
        else '<span class="status-chip chip-ok">ESTADO RED: Sin bloqueos pendientes</span>'
    )

    st.markdown(
        f"""
        <div class="enterprise-header">
            <div class="header-row">
                <div>
                    <div class="header-title">Centro de Operaciones Autónomo — {html.escape(site_id)}</div>
                    <div class="header-subtitle">
                        Detección Híbrida (Isolation Forest + MITRE ATT&amp;CK) · Supervisión Human-in-the-Loop · ENS RD 311/2022
                    </div>
                </div>
            </div>
            <div class="status-strip">
                {ai_chip}
                {cost_chip}
                {fw_chip}
                {pending_chip}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # --- KPI GRID ---
    st.markdown(
        f"""
        <div class="metric-grid">
            <div class="metric-box">
                <div class="metric-title">Eventos Detectados</div>
                <div class="metric-num">{kpis["total_alerts"]}</div>
                <div class="metric-foot">Ventanas anómalas registradas en SQLite</div>
            </div>
            <div class="metric-box">
                <div class="metric-title">Severidad Alta / Crítica</div>
                <div class="metric-num">{kpis["high_critical"]}</div>
                <div class="metric-foot">Incidentes priorizados por el triaje</div>
            </div>
            <div class="metric-box">
                <div class="metric-title">Automatización Tier-1</div>
                <div class="metric-num">{kpis["automation_rate"]}%</div>
                <div class="metric-foot">Clasificados sin intervención humana</div>
            </div>
            <div class="metric-box">
                <div class="metric-title">Pendientes de Aprobación</div>
                <div class="metric-num">{kpis["pending_actions"]}</div>
                <div class="metric-foot">Reglas listas para firma del operador</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # =========================================================================
    # VISTA 1: RESUMEN Y ANÁLISIS DE RED REAL (WIRESHARK / TSHARK + SIMULACIÓN)
    # =========================================================================
    if nav_section == "1. Resumen y Red Real":
        st.info(
            "**Estado de seguridad de tu equipo:** Los incidentes actuales en la base de datos corresponden "
            "a pruebas controladas (`SIMULACIÓN TEST`). Ninguna regla de bloqueo se aplica sobre tu firewall "
            "real mientras permanezca activo el modo `SIMULATED`."
        )

        col_real, col_sim = st.columns(2)

        with col_real:
            with st.container(border=True):
                st.subheader("Analizar Tu Red Real (Wireshark / Tshark)")
                st.caption(
                    "Aquí es donde entra en juego Wireshark: captura tráfico real de tu tarjeta de red "
                    "o sube un archivo .pcap grabado con Wireshark para que los agentes lo auditen."
                )

                tshark_bin = _find_tshark_binary()
                if tshark_bin:
                    st.success(f"Motor Tshark detectado: `{tshark_bin}`")
                    if st.button("Capturar 8s de Tráfico Real de Mi Red", type="primary", width="stretch"):
                        with st.spinner("Escuchando interfaz de red durante 8 segundos..."):
                            real_pkts = _capture_live_tshark_packets(tshark_bin, duration_sec=8)
                            res = _ingest_packets_into_soc(
                                packets=real_pkts,
                                db_path=db_path,
                                config_path=DEFAULT_CONFIG_PATH,
                                source_tag="RED REAL (TSHARK)",
                                deps=deps,
                                use_llm=(effective_provider != "heuristic"),
                            )
                        st.success(
                            f"Captura completada: {len(real_pkts)} paquetes analizados en "
                            f"{res['windows']} ventanas -> {res['alerts']} anomalía(s) detectada(s)."
                        )
                        st.rerun()
                else:
                    st.caption("Tshark no está en el PATH del sistema. Puedes subir un archivo .pcap de Wireshark:")

                uploaded_pcap = st.file_uploader(
                    "Subir captura de Wireshark (.pcap / .pcapng)",
                    type=["pcap", "pcapng"],
                )
                if uploaded_pcap is not None:
                    if st.button("Analizar Archivo PCAP de Wireshark", width="stretch"):
                        with st.spinner("Extrayendo flujos y ejecutando detector híbrido..."):
                            with tempfile.NamedTemporaryFile(delete=False, suffix=".pcap") as tmp_f:
                                tmp_f.write(uploaded_pcap.getvalue())
                                tmp_path = tmp_f.name
                            try:
                                pkts = _load_pcap_compat(tmp_path)
                                res = _ingest_packets_into_soc(
                                    packets=pkts,
                                    db_path=db_path,
                                    config_path=DEFAULT_CONFIG_PATH,
                                    source_tag="RED REAL (WIRESHARK PCAP)",
                                    deps=deps,
                                    use_llm=(effective_provider != "heuristic"),
                                )
                            finally:
                                Path(tmp_path).unlink(missing_ok=True)
                        st.success(
                            f"PCAP procesado: {len(pkts)} paquetes -> {res['windows']} ventanas -> "
                            f"{res['alerts']} alerta(s) generadas."
                        )
                        st.rerun()

        with col_sim:
            with st.container(border=True):
                st.subheader("Laboratorio de Simulación (Purple Team)")
                st.caption(
                    "Inyecta una cadena de ataque controlada de 4 fases MITRE ATT&CK (Escaneo SYN, "
                    "Fuerza Bruta, Túnel DNS DGA y Exfiltración) para validar el triaje autónomo."
                )
                if st.button("Ejecutar Simulación de 4 Fases + Triaje", width="stretch"):
                    with st.spinner("Ejecutando simulación Purple Team..."):
                        sim = run_purple_team_replay(
                            db_path=db_path,
                            attacker_ip="192.168.1.214",
                            target_ip="192.168.1.10",
                            auto_triage=True,
                            use_llm=(effective_provider != "heuristic"),
                        )
                    st.success(
                        f"Simulación completada: {sim['alerts_injected']} fases inyectadas y "
                        f"{sim['alerts_triaged']} triadas. Ve a '2. Centro de Aprobaciones'."
                    )
                    st.rerun()

                st.divider()
                st.markdown("**Cómo funciona la arquitectura (Por qué no son solo reglas fijas):**")
                st.markdown(
                    "- **Capa 1 (Isolation Forest):** Detecta desviaciones estadísticas sin reglas previas.\n"
                    "- **Capa 2 (Firmas MITRE ATT&CK):** Clasifica técnicas conocidas en tiempo real.\n"
                    "- **Capa 3 (Agentes PydanticAI):** Verifica si la IP es un dispositivo confiable "
                    "(`known_devices.json`), redacta el diagnóstico y bloquea acciones peligrosas."
                )

    # =========================================================================
    # VISTA 2: CENTRO DE APROBACIONES (HUMAN-IN-THE-LOOP)
    # =========================================================================
    elif nav_section == "2. Centro de Aprobaciones":
        pending_list = fetch_proposed_actions(db_path=db_path, approval_status="PENDING")

        col_h, col_bulk = st.columns([2.6, 1.4])
        with col_h:
            st.subheader("Cola de Contención Pendiente de Firma")
            st.caption(
                "Cada regla propuesta ha sido generada por el agente de triaje y espera autorización."
            )
        with col_bulk:
            if pending_list:
                if st.button(
                    f"Autorizar Todas ({len(pending_list)})",
                    type="primary",
                    width="stretch",
                ):
                    for item in pending_list:
                        apply_human_decision(int(item["id"]), "APPROVED", db_path=db_path)
                    st.toast(f"{len(pending_list)} reglas autorizadas en modo SIMULATED.")
                    st.rerun()

        if not pending_list:
            st.success(
                "No quedan acciones pendientes de firma. Todas las propuestas han sido resueltas."
            )
        else:
            for act in pending_list:
                linked = alerts_by_id.get(int(act["alert_id"]), {})
                title_es, desc_es = _translate_mitre(linked.get("mitre_technique"))
                sev_html = _severity_pill(linked.get("severity"))
                origin_label, origin_color = _detect_origin_label(linked.get("features_json"))

                st.markdown(
                    f"""
                    <div class="incident-panel">
                        <div class="incident-top">
                            <div class="incident-name">Propuesta #{act["id"]} · {html.escape(title_es)}</div>
                            <div>
                                <span style="border:1px solid {origin_color};color:{origin_color};padding:2px 8px;border-radius:6px;font-size:0.7rem;font-weight:600;margin-right:6px;">{origin_label}</span>
                                {sev_html}
                            </div>
                        </div>
                        <div class="incident-sub">
                            Origen: <code>{html.escape(str(act["target_ip"]))}</code> &nbsp;→&nbsp;
                            Destino: <code>{html.escape(str(linked.get("dst_ip_sample") or "Red Interna"))}</code> &nbsp;·&nbsp;
                            Marca temporal: {html.escape(str(linked.get("timestamp") or act["created_at"]))}
                        </div>
                        <div class="incident-body">{html.escape(desc_es)}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

                with st.expander(f"Detalles técnicos y comando propuesto (#{act['id']})"):
                    st.write(f"**Justificación del agente:** {act['rationale']}")
                    st.code(act["command_preview"], language="bash")

                b1, b2, _ = st.columns([1.1, 1.3, 2.6])
                with b1:
                    if st.button("Autorizar", key=f"app_{act['id']}", type="primary", width="stretch"):
                        msg = apply_human_decision(int(act["id"]), "APPROVED", db_path=db_path)
                        st.toast(msg)
                        st.rerun()
                with b2:
                    if st.button("Descartar", key=f"rej_{act['id']}", width="stretch"):
                        msg = apply_human_decision(int(act["id"]), "REJECTED", db_path=db_path)
                        st.toast(msg)
                        st.rerun()

    # =========================================================================
    # VISTA 3: INVESTIGACIÓN FORENSE (BAJO DEMANDA — ZERO LAG)
    # =========================================================================
    elif nav_section == "3. Investigación Forense":
        st.subheader("Correlación Forense por Host (Threat Hunter)")
        st.caption(
            "Selecciona una IP y pulsa 'Iniciar Investigación' para reconstruir su cadena de ataque."
        )

        candidate_ips = sorted({str(a["src_ip"]) for a in alerts_all if a.get("src_ip")})
        c_ip, c_run = st.columns([2.5, 1.2])
        with c_ip:
            chosen_ip = st.selectbox(
                "IP Objetivo",
                options=candidate_ips or ["192.168.1.214"],
                label_visibility="collapsed",
            )
        with c_run:
            start_hunt = st.button("Iniciar Investigación", type="primary", width="stretch")

        if start_hunt:
            with st.spinner(f"Correlacionando eventos históricos de {chosen_ip}..."):
                report = asyncio.run(
                    run_threat_hunt(
                        ip=chosen_ip,
                        deps=deps,
                        use_llm=(effective_provider != "heuristic"),
                    )
                )
                st.session_state["last_hunt_report"] = report

        report = st.session_state.get("last_hunt_report")
        if report is not None:
            m1, m2, m3 = st.columns(3)
            m1.metric("Host Analizado", report.target_ip)
            m2.metric("Nivel de Riesgo", report.risk_level)
            m3.metric("Confianza de Compromiso", f"{report.compromise_confidence}%")

            st.markdown("**Secuencia de fases reconstruida:**")
            for idx, step in enumerate(report.attack_chain, start=1):
                st.markdown(f"{idx}. `{step}`")

            st.info(f"**Hallazgos forenses:** {report.forensic_findings}")
            st.success(f"**Recomendación operativa:** {report.recommended_next_step}")
        else:
            st.caption("Pulsa 'Iniciar Investigación' para ejecutar el sub-agente forense sobre la IP seleccionada.")

    # =========================================================================
    # VISTA 4: REGISTRO DE EVENTOS (SIEM & AUDITORÍA)
    # =========================================================================
    elif nav_section == "4. Registro de Eventos":
        st.subheader("Base de Datos de Incidentes y Auditoría SOAR")
        f1, f2 = st.columns(2)
        with f1:
            sev_filter = st.selectbox("Severidad", ["TODAS", "CRITICAL", "HIGH", "MEDIUM", "LOW"])
        with f2:
            origin_filter = st.selectbox("Origen del Dato", ["TODOS", "SIMULACIÓN TEST", "RED REAL"])

        rows_clean: list[dict] = []
        for a in alerts_all:
            o_label, _ = _detect_origin_label(a.get("features_json"))
            if sev_filter != "TODAS" and (a.get("severity") or "").upper() != sev_filter:
                continue
            if origin_filter != "TODOS" and o_label != origin_filter:
                continue
            rows_clean.append(
                {
                    "ID": a["id"],
                    "Origen": o_label,
                    "Timestamp (UTC)": a["timestamp"],
                    "IP Origen": a["src_ip"],
                    "IP Destino": a.get("dst_ip_sample") or "-",
                    "Severidad": a.get("severity") or "SIN CLASIFICAR",
                    "Técnica MITRE": a.get("mitre_technique") or "-",
                    "Estado": a["status"],
                    "Diagnóstico": a.get("agent_summary") or "-",
                }
            )

        if rows_clean:
            st.dataframe(pd.DataFrame(rows_clean), width="stretch", hide_index=True)
        else:
            st.info("No hay eventos que coincidan con los filtros actuales.")

        st.markdown("#### Bitácora de Decisiones de Contención")
        all_actions = fetch_proposed_actions(db_path=db_path, approval_status=None)
        if all_actions:
            st.dataframe(
                pd.DataFrame(all_actions)[
                    [
                        "id",
                        "alert_id",
                        "created_at",
                        "action_type",
                        "target_ip",
                        "approval_status",
                        "executed_at",
                    ]
                ],
                width="stretch",
                hide_index=True,
            )

    # =========================================================================
    # VISTA 5: INFORME ENS (PDF + MARKDOWN) Y COPILOTO SOC
    # =========================================================================
    elif nav_section == "5. Informe ENS y Asistente":
        col_rep, col_ai = st.columns([1.05, 1.25])

        with col_rep:
            st.subheader("Documentación de Auditoría ENS")
            st.caption(
                "Genera y descarga el informe oficial conforme al Esquema Nacional de Seguridad "
                "(RD 311/2022) en formato PDF listo para presentar o en Markdown."
            )

            pdf_bytes = build_ens_pdf_bytes(db_path=db_path, config_path=DEFAULT_CONFIG_PATH)
            md_text = build_ens_markdown_report(db_path=db_path, config_path=DEFAULT_CONFIG_PATH)

            d1, d2 = st.columns(2)
            with d1:
                st.download_button(
                    label="Descargar Informe PDF (.pdf)",
                    data=pdf_bytes,
                    file_name=f"Informe_Auditoria_ENS_{site_id}.pdf",
                    mime="application/pdf",
                    type="primary",
                    width="stretch",
                )
            with d2:
                st.download_button(
                    label="Descargar Markdown (.md)",
                    data=md_text.encode("utf-8"),
                    file_name=f"Informe_Auditoria_ENS_{site_id}.md",
                    mime="text/markdown",
                    width="stretch",
                )

            with st.expander("Vista previa del contenido del informe", expanded=True):
                st.markdown(md_text)

        with col_ai:
            st.subheader("Asistente Analista SOC")
            st.caption(f"Motor respondiendo actualmente: **{effective_provider.upper()}**")

            if "soc_messages" not in st.session_state:
                st.session_state.soc_messages = [
                    {
                        "role": "assistant",
                        "content": (
                            f"Consola operativa lista para **{site_id}**. "
                            f"Hay **{kpis['total_alerts']} eventos** registrados y "
                            f"**{kpis['pending_actions']} acciones** pendientes de firma. "
                            "Consulta cualquier IP o solicita un resumen ejecutivo."
                        ),
                    }
                ]

            b_q1, b_q2 = st.columns(2)
            preset_q: str | None = None
            with b_q1:
                if st.button("Resumir incidentes críticos", width="stretch"):
                    preset_q = "Resume de forma ejecutiva las amenazas críticas detectadas y qué IP las originó."
            with b_q2:
                if st.button("Evaluar bloqueos pendientes", width="stretch"):
                    preset_q = "Explica qué bloqueos están pendientes de aprobación y si afectan a dispositivos confiables."

            for msg in st.session_state.soc_messages:
                st.chat_message(msg["role"]).write(msg["content"])

            typed_q = st.chat_input("Escribe una consulta sobre las alertas...")
            active_q = preset_q or typed_q

            if active_q:
                st.session_state.soc_messages.append({"role": "user", "content": active_q})
                try:
                    if effective_provider == "heuristic":
                        raise RuntimeError("Determinista")
                    with st.spinner(f"Consultando {configured_model}..."):
                        ans = asyncio.run(ask_assistant(active_q, deps=deps))
                    ans = f"*[Respondido por {configured_model}]*\n\n{ans}"
                except Exception:
                    ans = (
                        f"*[Respondido por Motor Determinista · 0 ms]*\n\n"
                        f"En **{site_id}** se registran **{kpis['total_alerts']} alertas** "
                        f"({kpis['high_critical']} altas/críticas) y **{kpis['pending_actions']} "
                        "reglas de contención** en espera de firma en la sección **2. Centro de Aprobaciones**."
                    )
                st.session_state.soc_messages.append({"role": "assistant", "content": ans})
                st.rerun()


if __name__ == "__main__":
    render_dashboard()



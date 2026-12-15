"""Consola Ejecutiva Local Agentic SOC — Arquitectura MSSP Multi-Tenant & ENS (RD 311/2022)."""

from __future__ import annotations

import asyncio
import html
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path

import pandas as pd
import streamlit as st

import src.sensor.pcap_reader as _pcap_mod
from scripts.export_incident_report import build_ens_markdown_report, build_ens_pdf_bytes
from scripts.generate_demo_pcap import build_demo_pcap
from src.agents.assistant_agent import ask_assistant
from src.agents.autonomous_worker import process_pending_alerts
from src.agents.hunter_agent import run_threat_hunt
from src.agents.llm_provider import (
    DEFAULT_CONFIG_PATH,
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


MITRE_PLAIN_ES: dict[str, tuple[str, str]] = {
    "T1046": (
        "Escaneo de Puertos y Servicios (Reconocimiento)",
        "Sondeo secuencial de puertos TCP para descubrir servicios vulnerables expuestos.",
    ),
    "T1110": (
        "Intento de Fuerza Bruta (Acceso a Credenciales)",
        "Ráfaga concentrada de conexiones hacia servicios de autenticación.",
    ),
    "T1071.004": (
        "Túnel DNS / Dominios DGA (Comando y Control)",
        "Consultas DNS con subdominios de alta entropía de Shannon característicos de malware C2.",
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


def _tenant_db_path(site_id: str, default_site: str, default_db: str) -> str:
    """Asigna una base de datos SQLite aislada por cada cliente/sede."""
    if site_id == default_site:
        return default_db
    slug = re.sub(r"[^a-zA-Z0-9_-]+", "_", site_id.strip()).strip("_").lower() or "tenant"
    return f"data/soc_{slug}.db"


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


def _load_pcap_compat(path: str) -> list[dict]:
    for fn_name in ("read_pcap_packets", "read_pcap", "load_pcap", "parse_pcap"):
        fn = getattr(_pcap_mod, fn_name, None)
        if callable(fn):
            return list(fn(path))
    raise AttributeError("No se encontró función lectora en src.sensor.pcap_reader")


def _ingest_packets_blind_pipeline(
    packets: list[dict],
    db_path: str,
    config_path: str,
    source_tag: str,
    deps: SOCDependencies,
    use_llm: bool,
) -> dict[str, int]:
    """Pipeline real sin etiquetas previas: Paquetes -> 8 Features -> ML + Reglas -> Agentes."""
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
            payload["ml_raw_score"] = round(float(raw_score), 5)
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
    origin = str(data.get("data_origin") or data.get("simulation_tag") or "PCAP DEMO")
    if "REAL" in origin.upper() or "WIRESHARK" in origin.upper() or "TSHARK" in origin.upper():
        return ("RED REAL", "#38BDF8")
    return ("TRÁFICO DEMO", "#94A3B8")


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
        "CRITICAL": ("rgba(239,68,68,0.14)", "#FCA5A5", "#EF4444", "CRÍTICO"),
        "HIGH": ("rgba(249,115,22,0.14)", "#FDBA74", "#F97316", "ALTO"),
        "MEDIUM": ("rgba(234,179,8,0.14)", "#FDE047", "#EAB308", "MEDIO"),
        "LOW": ("rgba(56,189,248,0.14)", "#7DD3FC", "#38BDF8", "BAJO"),
    }
    bg, fg, border, label = palette.get(sev, ("rgba(148,163,184,0.14)", "#CBD5E1", "#64748B", sev))
    return (
        f'<span style="background:{bg};color:{fg};border:1px solid {border};'
        f'padding:2px 9px;border-radius:5px;font-size:0.71rem;font-weight:600;'
        f'letter-spacing:0.05em;">{label}</span>'
    )


def _inject_minimal_css() -> None:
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
            padding-top: 1.1rem;
            padding-bottom: 2.5rem;
            max-width: 1380px;
        }
        /* Cabecera limpia estilo Apple / Entra ID */
        .top-bar {
            display: flex;
            flex-wrap: wrap;
            justify-content: space-between;
            align-items: center;
            gap: 0.75rem;
            padding-bottom: 0.9rem;
            margin-bottom: 1.1rem;
            border-bottom: 1px solid #1E293B;
        }
        .top-title {
            font-size: 1.4rem;
            font-weight: 700;
            color: #F8FAFC;
            margin: 0;
        }
        .top-sub {
            font-size: 0.82rem;
            color: #94A3B8;
            margin-top: 2px;
        }
        .pill-row {
            display: flex;
            flex-wrap: wrap;
            gap: 0.45rem;
        }
        .clean-pill {
            background: #111827;
            border: 1px solid #263147;
            color: #CBD5E1;
            padding: 4px 10px;
            border-radius: 6px;
            font-size: 0.75rem;
            font-weight: 500;
        }
        .pill-green {
            border-color: rgba(16, 185, 129, 0.4);
            color: #6EE7B7;
        }
        .pill-amber {
            border-color: rgba(245, 158, 11, 0.4);
            color: #FCD34D;
        }
        /* KPI Grid minimalista */
        .metric-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(215px, 1fr));
            gap: 0.85rem;
            margin-bottom: 1.25rem;
        }
        .metric-box {
            background: #111827;
            border: 1px solid #1F2937;
            border-radius: 10px;
            padding: 0.9rem 1.1rem;
        }
        .metric-title {
            font-size: 0.73rem;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            color: #94A3B8;
        }
        .metric-num {
            font-size: 1.7rem;
            font-weight: 700;
            color: #F8FAFC;
            margin: 0.2rem 0;
        }
        .metric-foot {
            font-size: 0.75rem;
            color: #64748B;
        }
        /* Tarjetas de incidentes */
        .incident-panel {
            background: #111827;
            border: 1px solid #1F2937;
            border-radius: 10px;
            padding: 0.95rem 1.15rem;
            margin-bottom: 0.5rem;
        }
        .incident-top {
            display: flex;
            flex-wrap: wrap;
            justify-content: space-between;
            align-items: center;
            gap: 0.5rem;
            margin-bottom: 0.35rem;
        }
        .incident-name {
            font-size: 0.98rem;
            font-weight: 600;
            color: #F8FAFC;
        }
        .incident-sub {
            font-size: 0.8rem;
            color: #94A3B8;
            margin-bottom: 0.35rem;
        }
        .incident-body {
            font-size: 0.86rem;
            color: #CBD5E1;
            line-height: 1.45;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def render_dashboard() -> None:
    """Renderiza la consola ejecutiva y multi-tenant."""
    st.set_page_config(
        page_title="Local Agentic SOC · Consola de Operaciones",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    _inject_minimal_css()

    cfg = load_soc_settings(DEFAULT_CONFIG_PATH) if Path(DEFAULT_CONFIG_PATH).is_file() else {}
    default_db = str(cfg.get("database", {}).get("db_path", DEFAULT_DB_PATH))
    default_site = str(cfg.get("tenant", {}).get("site_id", "Cliente-Auditado-01"))
    enforcement_mode = str(cfg.get("enforcement", {}).get("mode", "SIMULATED"))
    configured_model = str(cfg.get("ollama", {}).get("model_name", "qwen2.5:7b"))
    ollama_url = str(cfg.get("ollama", {}).get("base_url", "http://127.0.0.1:11434/v1"))

    ollama_online, installed_models = probe_ollama_status(ollama_url)

    if "custom_tenants" not in st.session_state:
        st.session_state["custom_tenants"] = [
            default_site,
            "Sede-Madrid-Central",
            "Planta-Industrial-Bcn",
        ]

    # --- BARRA LATERAL: NAVEGACIÓN Y AISLAMIENTO REAL POR CLIENTE ---
    with st.sidebar:
        st.markdown("### LOCAL AGENTIC SOC")
        st.caption("Arquitectura SIEM · SOC · SOAR")

        nav_section = st.radio(
            "Secciones",
            options=[
                "1. Arquitectura y Red Real",
                "2. Centro de Aprobaciones",
                "3. Comparativa ML vs. LLM",
                "4. Investigación Forense",
                "5. Registro y Auditoría ENS",
            ],
            label_visibility="collapsed",
        )

        st.divider()
        site_id = st.selectbox(
            "Entidad / Cliente (BD Aislada)",
            options=st.session_state["custom_tenants"],
            index=0,
        )
        db_path = _tenant_db_path(site_id, default_site, default_db)
        st.caption(f"Almacén activo: `{db_path}`")

        with st.expander("Dar de alta nuevo cliente", expanded=False):
            new_client = st.text_input("Nombre de entidad", placeholder="Ej. Hospital-Norte")
            if st.button("Crear entorno aislado", width="stretch") and new_client.strip():
                clean_name = new_client.strip()
                if clean_name not in st.session_state["custom_tenants"]:
                    st.session_state["custom_tenants"].append(clean_name)
                new_db = _tenant_db_path(clean_name, default_site, default_db)
                init_db(new_db)
                st.rerun()

        st.divider()
        engine_choices = ["auto", "heuristic", "ollama", "vllm", "enterprise_api"]
        engine_labels = {
            "auto": f"Automático ({'Ollama ' + configured_model if ollama_online else 'Determinista'})",
            "heuristic": "Determinista (ML + Reglas · 0 ms)",
            "ollama": f"Ollama Local ({configured_model} · {'ONLINE' if ollama_online else 'OFFLINE'})",
            "vllm": "vLLM On-Premise",
            "enterprise_api": "API Externa (De pago)",
        }
        selected_mode = st.selectbox(
            "Motor de Clasificación",
            options=engine_choices,
            index=0,
            format_func=lambda k: engine_labels.get(k, k),
        )

        effective_provider = (
            ("ollama" if ollama_online else "heuristic")
            if selected_mode == "auto"
            else selected_mode
        )
        os.environ["SOC_LLM_PROVIDER"] = effective_provider

        if installed_models:
            st.caption("Modelos Ollama locales: " + ", ".join(installed_models))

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

    # --- CABECERA MINIMALISTA (SIN CAJAS RECARGADAS) ---
    ai_label = (
        f"IA: Ollama ({configured_model})"
        if effective_provider == "ollama" and ollama_online
        else f"IA: {effective_provider.upper()}"
    )
    cost_class = "pill-amber" if effective_provider == "enterprise_api" else "pill-green"
    cost_label = "Coste: API Externa" if effective_provider == "enterprise_api" else "Coste: 0,00 EUR · Local"
    pending_class = "pill-amber" if int(kpis["pending_actions"]) > 0 else "pill-green"
    pending_label = (
        f"{kpis['pending_actions']} acción(es) pendiente(s)"
        if int(kpis["pending_actions"]) > 0
        else "Sin bloqueos pendientes"
    )

    st.markdown(
        f"""
        <div class="top-bar">
            <div>
                <div class="top-title">{html.escape(site_id)}</div>
                <div class="top-sub">
                    SIEM (Captura y Ventanas 10s) &rarr; SOC (Isolation Forest + Agentes) &rarr; SOAR ({html.escape(enforcement_mode)})
                </div>
            </div>
            <div class="pill-row">
                <span class="clean-pill pill-green">{html.escape(ai_label)}</span>
                <span class="clean-pill {cost_class}">{cost_label}</span>
                <span class="clean-pill {pending_class}">{pending_label}</span>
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
                <div class="metric-title">Ventanas Anómalas</div>
                <div class="metric-num">{kpis["total_alerts"]}</div>
                <div class="metric-foot">Detectadas en {html.escape(site_id)}</div>
            </div>
            <div class="metric-box">
                <div class="metric-title">Severidad Alta / Crítica</div>
                <div class="metric-num">{kpis["high_critical"]}</div>
                <div class="metric-foot">Clasificadas por riesgo operativo</div>
            </div>
            <div class="metric-box">
                <div class="metric-title">Triaje Autónomo</div>
                <div class="metric-num">{kpis["automation_rate"]}%</div>
                <div class="metric-foot">Procesadas sin intervención manual</div>
            </div>
            <div class="metric-box">
                <div class="metric-title">Pendientes de Firma</div>
                <div class="metric-num">{kpis["pending_actions"]}</div>
                <div class="metric-foot">En cuarentena Human-in-the-Loop</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # =========================================================================
    # VISTA 1: ARQUITECTURA REAL Y CAPTURA DE RED (WIRESHARK / PCAP CIEGO)
    # =========================================================================
    if nav_section == "1. Arquitectura y Red Real":
        with st.expander("Cómo trabajan juntos SIEM, SOC y SOAR en este proyecto", expanded=False):
            c_a, c_b, c_c = st.columns(3)
            c_a.markdown(
                "**1. SIEM (Sensor + ML)**\n\n"
                "Lee paquetes de red (`tshark` o `.pcap`), agrupa cada 10s por IP y extrae 8 métricas "
                "(entropía DNS, ratio SYN/ACK, puertos únicos). `IsolationForest` aísla lo anómalo "
                "sin reglas previas."
            )
            c_b.markdown(
                "**2. SOC (Agentes Inteligentes)**\n\n"
                "Los agentes reciben la ventana anómala **sin etiqueta**, consultan si la IP es de "
                "confianza (`known_devices.json`), mapean la técnica MITRE ATT&CK y redactan el diagnóstico."
            )
            c_c.markdown(
                "**3. SOAR (Contención Gobernada)**\n\n"
                "Genera el comando de bloqueo y lo deja detenido en `PENDING` hasta que tú pulsas "
                "**Autorizar**. En modo `SIMULATED` nunca modifica tu red real."
            )

        col_real, col_blind = st.columns(2)

        with col_real:
            with st.container(border=True):
                st.subheader("1. Analizar Tráfico Real (Wireshark / Tshark)")
                st.caption(
                    "Captura paquetes reales de tu tarjeta de red o carga un archivo .pcap guardado "
                    "desde Wireshark para que los agentes lo clasifiquen."
                )

                tshark_bin = _find_tshark_binary()
                if tshark_bin:
                    st.caption(f"Tshark operativo: `{tshark_bin}`")
                    if st.button("Capturar 8s de Mi Red Real y Clasificar", type="primary", width="stretch"):
                        with st.spinner("Escuchando interfaz de red y ejecutando pipeline..."):
                            real_pkts = _capture_live_tshark_packets(tshark_bin, duration_sec=8)
                            res = _ingest_packets_blind_pipeline(
                                packets=real_pkts,
                                db_path=db_path,
                                config_path=DEFAULT_CONFIG_PATH,
                                source_tag="RED REAL (TSHARK)",
                                deps=deps,
                                use_llm=(effective_provider != "heuristic"),
                            )
                        st.success(
                            f"Analizados {len(real_pkts)} paquetes reales ({res['windows']} ventanas) -> "
                            f"{res['alerts']} alerta(s) detectadas."
                        )
                        st.rerun()
                else:
                    st.caption("Tshark no detectado en el PATH. Sube un archivo .pcap de Wireshark:")

                up_file = st.file_uploader(
                    "Cargar captura Wireshark (.pcap / .pcapng)",
                    type=["pcap", "pcapng"],
                )
                if up_file is not None and st.button("Analizar PCAP con los Agentes", width="stretch"):
                    with st.spinner("Extrayendo características y clasificando..."):
                        with tempfile.NamedTemporaryFile(delete=False, suffix=".pcap") as tmp_f:
                            tmp_f.write(up_file.getvalue())
                            tmp_path = tmp_f.name
                        try:
                            pkts = _load_pcap_compat(tmp_path)
                            res = _ingest_packets_blind_pipeline(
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
                        f"{res['alerts']} alerta(s) clasificadas."
                    )
                    st.rerun()

        with col_blind:
            with st.container(border=True):
                st.subheader("2. Prueba Ciega sobre Paquetes Crudos (PCAP)")
                st.caption(
                    "Genera un archivo de red mixto (`demo_mixed.pcap`) con tráfico normal + escaneo SYN + "
                    "túnel DNS y lo pasa **sin etiquetas** por Isolation Forest y los Agentes para demostrar "
                    "que son ellos quienes descubren y clasifican cada ataque."
                )
                if st.button("Inyectar Tráfico Crudo y Clasificar desde Cero", width="stretch"):
                    with st.spinner("Generando paquetes crudos y ejecutando detección + triaje..."):
                        pcap_path = build_demo_pcap("data/sample_pcaps/demo_mixed.pcap")
                        pkts = _load_pcap_compat(str(pcap_path))
                        res = _ingest_packets_blind_pipeline(
                            packets=pkts,
                            db_path=db_path,
                            config_path=DEFAULT_CONFIG_PATH,
                            source_tag="PCAP CRUDO (CLASIFICADO POR IA)",
                            deps=deps,
                            use_llm=(effective_provider != "heuristic"),
                        )
                    st.success(
                        f"Procesados {len(pkts)} paquetes crudos -> {res['alerts']} amenazas "
                        f"descubiertas y clasificadas en MITRE ATT&CK."
                    )
                    st.rerun()

                if int(kpis["total_alerts"]) == 0:
                    st.info(
                        f"La sede **{site_id}** está recién creada y limpia (0 eventos). "
                        "Usa cualquiera de los dos botones superiores para poblarla con datos reales o de prueba."
                    )

    # =========================================================================
    # VISTA 2: CENTRO DE APROBACIONES (HUMAN-IN-THE-LOOP)
    # =========================================================================
    elif nav_section == "2. Centro de Aprobaciones":
        pending_list = fetch_proposed_actions(db_path=db_path, approval_status="PENDING")

        c_head, c_all = st.columns([2.6, 1.4])
        with c_head:
            st.subheader(f"Cola de Contención — {site_id}")
            st.caption("Propuestas generadas por el agente de triaje pendientes de validación humana.")
        with c_all:
            if pending_list and st.button(
                f"Autorizar Todas ({len(pending_list)})",
                type="primary",
                width="stretch",
            ):
                for item in pending_list:
                    apply_human_decision(int(item["id"]), "APPROVED", db_path=db_path)
                st.toast(f"{len(pending_list)} reglas autorizadas en {site_id}.")
                st.rerun()

        if not pending_list:
            st.success(f"No hay acciones pendientes de firma en **{site_id}**.")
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
                                <span style="border:1px solid {origin_color};color:{origin_color};padding:2px 8px;border-radius:5px;font-size:0.7rem;font-weight:600;margin-right:6px;">{origin_label}</span>
                                {sev_html}
                            </div>
                        </div>
                        <div class="incident-sub">
                            Origen: <code>{html.escape(str(act["target_ip"]))}</code> &rarr;
                            Destino: <code>{html.escape(str(linked.get("dst_ip_sample") or "Red Interna"))}</code> ·
                            {html.escape(str(linked.get("timestamp") or act["created_at"]))}
                        </div>
                        <div class="incident-body">{html.escape(desc_es)}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

                with st.expander(f"Ver métricas de red y comando propuesto (#{act['id']})"):
                    st.write(f"**Diagnóstico del agente:** {act['rationale']}")
                    st.code(act["command_preview"], language="bash")
                    if linked.get("features_json"):
                        st.json(json.loads(linked["features_json"]))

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
    # VISTA 3: BANCO COMPARATIVO (ML + REGLAS VS. AGENTE LLM LOCAL)
    # =========================================================================
    elif nav_section == "3. Comparativa ML vs. LLM":
        st.subheader("Demostración Experimental: Motor Determinista vs. Agente LLM Local")
        st.caption(
            "Evalúa exactamente la misma ventana de tráfico con ambos enfoques para comprobar "
            "cómo el LLM local aporta razonamiento contextual y recomendaciones sin coste por token."
        )

        if not alerts_all:
            st.info(
                f"No hay alertas en **{site_id}** todavía. Ve a **1. Arquitectura y Red Real** "
                "para inyectar tráfico crudo o capturar red real."
            )
        else:
            options_map = {
                f"Alerta #{a['id']} · {a['src_ip']} · Score ML={a['anomaly_score']}": a
                for a in alerts_all[:30]
            }
            chosen_label = st.selectbox("Selecciona una ventana anómala:", list(options_map.keys()))
            chosen_alert = options_map[chosen_label]

            with st.expander("Vector de 8 características extraídas de los paquetes", expanded=True):
                st.json(json.loads(chosen_alert["features_json"]))

            if st.button("Ejecutar Comparativa Lado a Lado", type="primary", width="stretch"):
                from src.agents import triage_agent as _triage_mod
                from src.ml.rules_engine import evaluate_rules as _eval_rules
                from src.db.models import FlowWindow as _FlowWindow, TriageReport as _TriageReport

                feats_dict = json.loads(chosen_alert.get("features_json") or "{}")
                fw = _FlowWindow(
                    window_start=str(chosen_alert.get("timestamp") or "2026-01-01T00:00:00Z"),
                    window_end=str(chosen_alert.get("timestamp") or "2026-01-01T00:00:05Z"),
                    src_ip=str(chosen_alert.get("src_ip") or "0.0.0.0"),
                    dst_ip_sample=chosen_alert.get("dst_ip_sample"),
                    packet_count=int(feats_dict.get("packet_count", 0)),
                    byte_count=int(feats_dict.get("byte_count", 0)),
                    unique_dst_ips=int(feats_dict.get("unique_dst_ips", 1)),
                    unique_dst_ports=int(feats_dict.get("unique_dst_ports", 1)),
                    syn_ack_ratio=float(feats_dict.get("syn_ack_ratio", 0.0)),
                    avg_packet_size=float(feats_dict.get("avg_packet_size", 0.0)),
                    dns_query_count=int(feats_dict.get("dns_query_count", 0)),
                    max_dns_entropy=float(feats_dict.get("max_dns_entropy", 0.0)),
                )

                # 1. Evaluación Determinista (ML + Reglas)
                t0 = time.perf_counter()
                rules_hit = _eval_rules(fw)
                top_rule = rules_hit[0] if rules_hit else None
                det_report = _TriageReport(
                    alert_id=chosen_alert.get("id"),
                    severity=top_rule.severity if top_rule else "MEDIUM",
                    mitre_technique=top_rule.mitre_id if top_rule else "Anomalía Estadística (Isolation Forest)",
                    summary=top_rule.description if top_rule else f"Score ML {chosen_alert.get('anomaly_score')} por debajo del umbral.",
                    recommended_action="BLOCK_IP" if (top_rule and top_rule.severity in {"HIGH", "CRITICAL"}) else "MONITOR_ONLY",
                    rationale="Evaluación determinista sin tokens LLM sobre las 8 métricas de ventana.",
                )
                det_ms = round((time.perf_counter() - t0) * 1000, 1)

                # 2. Evaluación Agente LLM Local (Ollama)
                llm_report = None
                llm_ms = 0.0
                llm_err = None
                if ollama_online:
                    t1 = time.perf_counter()
                    try:
                        ag = getattr(_triage_mod, "triage_agent", None)
                        if ag is not None and hasattr(ag, "run"):
                            res_ag = asyncio.run(
                                ag.run(
                                    f"Analiza esta alerta de red y devuelve el diagnóstico: {json.dumps(chosen_alert, default=str)}",
                                    deps=deps,
                                )
                            )
                            out = getattr(res_ag, "output", res_ag)
                            if isinstance(out, _TriageReport):
                                llm_report = out
                            else:
                                llm_report = _TriageReport(
                                    alert_id=chosen_alert.get("id"),
                                    severity=det_report.severity,
                                    mitre_technique=det_report.mitre_technique,
                                    summary=str(out),
                                    recommended_action=det_report.recommended_action,
                                    rationale="Respuesta generada por el agente Ollama local.",
                                )
                        else:
                            llm_err = "triage_agent no expuesto en src.agents.triage_agent"
                        llm_ms = round((time.perf_counter() - t1) * 1000, 1)
                    except Exception as exc:
                        llm_err = str(exc)

                st.session_state["benchmark_result"] = {
                    "det_report": det_report,
                    "det_ms": det_ms,
                    "llm_report": llm_report,
                    "llm_ms": llm_ms,
                    "llm_err": llm_err,
                }

            bench = st.session_state.get("benchmark_result")
            if bench:
                col_det, col_llm = st.columns(2)
                with col_det:
                    with st.container(border=True):
                        r_det = bench["det_report"]
                        st.markdown("### Capa Determinista (ML + Reglas)")
                        st.caption(f"Latencia: **{bench['det_ms']} ms** · Coste: **0,00 EUR**")
                        st.markdown(f"**Severidad:** `{r_det.severity}`")
                        st.markdown(f"**MITRE ATT&CK:** `{r_det.mitre_technique}`")
                        st.markdown(f"**Acción:** `{r_det.recommended_action}`")
                        st.write(r_det.summary)

                with col_llm:
                    with st.container(border=True):
                        st.markdown(f"### Agente Local ({configured_model})")
                        if bench["llm_report"] is not None:
                            r_llm = bench["llm_report"]
                            st.caption(f"Latencia: **{bench['llm_ms']} ms** · Coste: **0,00 EUR**")
                            st.markdown(f"**Severidad:** `{r_llm.severity}`")
                            st.markdown(f"**MITRE ATT&CK:** `{r_llm.mitre_technique}`")
                            st.markdown(f"**Acción:** `{r_llm.recommended_action}`")
                            st.write(r_llm.summary)
                            st.info(f"**Razonamiento contextual:** {r_llm.rationale}")
                        elif not ollama_online:
                            st.warning(
                                "Ollama no está activo en http://127.0.0.1:11434. "
                                "Inicia Ollama en Windows (`ollama serve`) para ejecutar el agente LLM."
                            )
                        else:
                            st.error(f"Error al consultar Ollama: {bench['llm_err']}")

    # =========================================================================
    # VISTA 4: INVESTIGACIÓN FORENSE (THREAT HUNTER)
    # =========================================================================
    elif nav_section == "4. Investigación Forense":
        st.subheader(f"Correlación Forense por Host — {site_id}")
        candidate_ips = sorted({str(a["src_ip"]) for a in alerts_all if a.get("src_ip")})
        c_ip, c_run = st.columns([2.5, 1.2])
        with c_ip:
            chosen_ip = st.selectbox(
                "IP Objetivo",
                options=candidate_ips or ["192.168.1.99"],
                label_visibility="collapsed",
            )
        with c_run:
            start_hunt = st.button("Iniciar Investigación", type="primary", width="stretch")

        if start_hunt:
            with st.spinner(f"Correlacionando historial de {chosen_ip}..."):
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
            st.markdown("**Secuencia reconstruida:**")
            for idx, step in enumerate(report.attack_chain, start=1):
                st.markdown(f"{idx}. `{step}`")
            st.info(f"**Hallazgos forenses:** {report.forensic_findings}")
            st.success(f"**Recomendación operativa:** {report.recommended_next_step}")

    # =========================================================================
    # VISTA 5: REGISTRO, INFORME PDF/ENS Y COPILOTO
    # =========================================================================
    elif nav_section == "5. Registro y Auditoría ENS":
        tab_ev, tab_ens, tab_chat = st.tabs(
            ["Registro de Eventos", "Informe Oficial ENS (PDF / MD)", "Copiloto Analista"]
        )

        with tab_ev:
            rows_clean: list[dict] = []
            for a in alerts_all:
                o_label, _ = _detect_origin_label(a.get("features_json"))
                rows_clean.append(
                    {
                        "ID": a["id"],
                        "Origen": o_label,
                        "Timestamp": a["timestamp"],
                        "IP Origen": a["src_ip"],
                        "Severidad": a.get("severity") or "-",
                        "MITRE ATT&CK": a.get("mitre_technique") or "-",
                        "Estado": a["status"],
                        "Diagnóstico": a.get("agent_summary") or "-",
                    }
                )
            if rows_clean:
                st.dataframe(pd.DataFrame(rows_clean), width="stretch", hide_index=True)
            else:
                st.info(f"Sin eventos registrados en {site_id}.")

        with tab_ens:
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
            with st.expander("Vista previa del informe", expanded=True):
                st.markdown(md_text)

        with tab_chat:
            chat_key = f"soc_messages_{site_id}"
            if chat_key not in st.session_state:
                st.session_state[chat_key] = [
                    {
                        "role": "assistant",
                        "content": (
                            f"Copiloto conectado a **{site_id}** (`{db_path}`). "
                            f"Eventos actuales: **{kpis['total_alerts']}** | "
                            f"Pendientes: **{kpis['pending_actions']}**."
                        ),
                    }
                ]

            for msg in st.session_state[chat_key]:
                st.chat_message(msg["role"]).write(msg["content"])

            if prompt := st.chat_input(f"Consulta sobre {site_id}..."):
                st.session_state[chat_key].append({"role": "user", "content": prompt})
                try:
                    if effective_provider == "heuristic":
                        raise RuntimeError("Determinista")
                    with st.spinner(f"Consultando {configured_model}..."):
                        ans = asyncio.run(ask_assistant(prompt, deps=deps))
                except Exception:
                    ans = (
                        f"En **{site_id}** constan **{kpis['total_alerts']} alertas** "
                        f"({kpis['high_critical']} altas/críticas) y **{kpis['pending_actions']} "
                        "acciones** pendientes de aprobación."
                    )
                st.session_state[chat_key].append({"role": "assistant", "content": ans})
                st.rerun()


if __name__ == "__main__":
    render_dashboard()

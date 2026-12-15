"""Consola Táctica Ejecutiva para Local Agentic SOC (Modelo MSSP · ENS RD 311/2022)."""

from __future__ import annotations

import asyncio
import html
import os
from pathlib import Path

import pandas as pd
import streamlit as st

from scripts.export_incident_report import build_ens_markdown_report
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
    update_action_approval,
)

PROVIDER_LABELS: dict[str, str] = {
    "ollama": "🟢 Ollama Local (0,00 € · 100% Privado)",
    "heuristic": "⚡ Motor Determinista (0,00 € · Instantáneo)",
    "vllm": "🔵 vLLM On-Premise (0,00 € · Servidor Propio)",
    "enterprise_api": "🟠 API Empresarial Externa (Requiere API Key)",
}

MITRE_HUMAN_TITLES: dict[str, tuple[str, str]] = {
    "T1046": (
        "Escaneo de Puertos y Servicios (Reconocimiento)",
        "Un equipo está sondeando múltiples puertos de tu red para descubrir servicios vulnerables.",
    ),
    "T1110": (
        "Ataque de Fuerza Bruta (Acceso a Credenciales)",
        "Se detectan intentos repetitivos y concentrados de autenticación contra un servicio interno.",
    ),
    "T1071.004": (
        "Túnel DNS / Dominios DGA (Comando y Control)",
        "Consultas DNS con nombres aleatorios de alta entropía usadas por malware para comunicarse con su servidor.",
    ),
    "T1048": (
        "Exfiltración de Datos Saliente",
        "Transferencia anómala de gran volumen de datos desde un equipo interno hacia una IP externa.",
    ),
    "T1498": (
        "Inundación de Tráfico / Denegación de Servicio",
        "Ráfaga masiva de paquetes dirigida a saturar la disponibilidad de un activo de red.",
    ),
}


def compute_soc_kpis(db_path: str = DEFAULT_DB_PATH) -> dict[str, int | float]:
    """Calcula métricas ejecutivas para la cabecera de la consola táctica."""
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


def _translate_mitre(mitre_raw: str | None) -> tuple[str, str]:
    if not mitre_raw:
        return (
            "Comportamiento Anómalo Detectado",
            "Desviación estadística detectada por el motor de aprendizaje automático.",
        )
    for code, info in MITRE_HUMAN_TITLES.items():
        if code in mitre_raw:
            return info
    return (mitre_raw, "Actividad sospechosa clasificada según la matriz MITRE ATT&CK.")


def _severity_badge(severity: str | None) -> str:
    sev = (severity or "MEDIUM").upper()
    styles = {
        "CRITICAL": ("#FEE2E2", "#991B1B", "CRÍTICO"),
        "HIGH": ("#FFEDD5", "#9A3412", "ALTO"),
        "MEDIUM": ("#FEF3C7", "#92400E", "MEDIO"),
        "LOW": ("#E0F2FE", "#075985", "BAJO"),
    }
    bg, fg, label = styles.get(sev, ("#E2E8F0", "#1E293B", sev))
    return (
        f'<span style="background:{bg};color:{fg};padding:3px 10px;border-radius:999px;'
        f'font-size:0.75rem;font-weight:700;letter-spacing:0.04em;">{label}</span>'
    )


def _inject_custom_css() -> None:
    st.markdown(
        """
        <style>
        .block-container {
            padding-top: 1.4rem;
            padding-bottom: 2.5rem;
            max-width: 1380px;
        }
        /* Banner ejecutivo superior */
        .soc-hero {
            background: linear-gradient(135deg, #0F172A 0%, #1E293B 100%);
            border: 1px solid #334155;
            border-radius: 14px;
            padding: 1.25rem 1.5rem;
            margin-bottom: 1.2rem;
            box-shadow: 0 10px 25px -5px rgba(0, 0, 0, 0.35);
        }
        .soc-hero-top {
            display: flex;
            flex-wrap: wrap;
            justify-content: space-between;
            align-items: center;
            gap: 0.75rem;
            margin-bottom: 0.65rem;
        }
        .soc-title {
            font-size: 1.55rem;
            font-weight: 800;
            color: #F8FAFC;
            margin: 0;
        }
        .soc-pill-cost {
            background: rgba(16, 185, 129, 0.14);
            border: 1px solid rgba(16, 185, 129, 0.45);
            color: #6EE7B7;
            padding: 4px 12px;
            border-radius: 999px;
            font-size: 0.8rem;
            font-weight: 600;
        }
        .soc-posture-alert {
            background: rgba(239, 68, 68, 0.12);
            border-left: 4px solid #EF4444;
            padding: 0.75rem 1rem;
            border-radius: 8px;
            color: #FECACA;
            font-size: 0.94rem;
        }
        .soc-posture-ok {
            background: rgba(16, 185, 129, 0.12);
            border-left: 4px solid #10B981;
            padding: 0.75rem 1rem;
            border-radius: 8px;
            color: #A7F3D0;
            font-size: 0.94rem;
        }
        /* Grid responsivo de KPIs */
        .kpi-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
            gap: 0.9rem;
            margin-bottom: 1.3rem;
        }
        .kpi-card {
            background: #111827;
            border: 1px solid #1F2937;
            border-radius: 12px;
            padding: 1rem 1.15rem;
            transition: transform 0.15s ease, border-color 0.15s ease;
        }
        .kpi-card:hover {
            border-color: #38BDF8;
            transform: translateY(-2px);
        }
        .kpi-label {
            font-size: 0.8rem;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            color: #94A3B8;
            margin-bottom: 0.35rem;
        }
        .kpi-value {
            font-size: 1.85rem;
            font-weight: 800;
            color: #F8FAFC;
            line-height: 1.1;
        }
        .kpi-sub {
            font-size: 0.78rem;
            color: #64748B;
            margin-top: 0.35rem;
        }
        /* Tarjetas de incidentes humanizados */
        .threat-card {
            background: #111827;
            border: 1px solid #1F2937;
            border-left: 4px solid #F59E0B;
            border-radius: 12px;
            padding: 1rem 1.2rem;
            margin-bottom: 0.6rem;
        }
        .threat-header {
            display: flex;
            flex-wrap: wrap;
            justify-content: space-between;
            align-items: center;
            gap: 0.5rem;
            margin-bottom: 0.45rem;
        }
        .threat-title {
            font-size: 1.05rem;
            font-weight: 700;
            color: #F8FAFC;
        }
        .threat-meta {
            font-size: 0.85rem;
            color: #94A3B8;
            margin-bottom: 0.45rem;
        }
        .threat-desc {
            font-size: 0.92rem;
            color: #CBD5E1;
            line-height: 1.45;
        }
        /* Estilizado de pestañas */
        .stTabs [data-baseweb="tab-list"] {
            gap: 0.4rem;
            background: #111827;
            padding: 0.35rem;
            border-radius: 10px;
            border: 1px solid #1F2937;
        }
        .stTabs [data-baseweb="tab"] {
            border-radius: 8px;
            padding: 0.5rem 1rem;
            font-weight: 600;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def _instant_executive_summary(kpis: dict[str, int | float], site_id: str) -> str:
    if int(kpis["pending_actions"]) > 0:
        return (
            f"👋 **Resumen de situación en {site_id}:**\n\n"
            f"El sistema ha analizado **{kpis['total_alerts']} eventos anómalos** de forma autónoma "
            f"(**{kpis['automation_rate']}%** triados sin intervención manual) y ha preparado "
            f"**{kpis['pending_actions']} reglas de bloqueo preventivo** que esperan tu autorización "
            "en la pestaña **Centro de Mando**.\n\n"
            "Puedes preguntarme por cualquier IP sospechosa o usar los botones rápidos inferiores."
        )
    return (
        f"👋 **Estado de {site_id}: Todo bajo control.**\n\n"
        f"Se han procesado **{kpis['total_alerts']} eventos** y no quedan acciones pendientes de firma. "
        "Si deseas poner a prueba las defensas, lanza una simulación desde el panel lateral."
    )


def render_dashboard() -> None:
    """Renderiza la interfaz ejecutiva y responsiva de Streamlit."""
    st.set_page_config(
        page_title="Local Agentic SOC — Centro de Mando MSSP",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    _inject_custom_css()

    cfg = load_soc_settings(DEFAULT_CONFIG_PATH) if Path(DEFAULT_CONFIG_PATH).is_file() else {}
    default_db = str(cfg.get("database", {}).get("db_path", DEFAULT_DB_PATH))
    default_site = str(cfg.get("tenant", {}).get("site_id", "Cliente-Auditado-01"))
    enforcement_mode = str(cfg.get("enforcement", {}).get("mode", "SIMULATED"))

    # --- BARRA LATERAL LIMPIA Y ORIENTADA AL OPERADOR ---
    with st.sidebar:
        st.markdown("### 🛡️ Local Agentic SOC")
        st.caption("Panel de Gobierno MSSP & Auditoría ENS")

        site_id = st.selectbox(
            "🏢 Sede / Cliente Supervisado",
            options=[default_site, "Sede-Madrid-Central", "Planta-Industrial-Bcn"],
            index=0,
        )

        current_provider = get_active_provider_name(DEFAULT_CONFIG_PATH)
        provider_keys = list(PROVIDER_LABELS.keys())
        default_idx = provider_keys.index(current_provider) if current_provider in provider_keys else 0
        selected_provider = st.selectbox(
            "🧠 Motor de Inteligencia Artificial",
            options=provider_keys,
            index=default_idx,
            format_func=lambda k: PROVIDER_LABELS.get(k, k),
        )
        os.environ["SOC_LLM_PROVIDER"] = selected_provider

        if selected_provider == "enterprise_api":
            st.warning("⚠️ Modo externo activo: puede consumir saldo según tu proveedor API.")
        else:
            st.success("💶 Coste operativo: **0,00 €** (Ejecución 100 % local)")

        with st.expander("⚙️ Configuración Técnica", expanded=False):
            db_path = st.text_input("Base de datos SQLite", value=default_db)
            st.caption(f"Modo Firewall SOAR: **{enforcement_mode}** (nunca ejecuta sin firma)")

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

        st.divider()
        st.markdown("**Acciones Rápidas**")

        if st.button("⚡ Analizar Alertas Nuevas (Triaje IA)", width="stretch"):
            with st.spinner("Clasificando alertas pendientes..."):
                processed = asyncio.run(
                    process_pending_alerts(deps=deps, use_llm=(selected_provider != "heuristic"))
                )
            st.toast(f"Triaje completado: {processed} alerta(s) clasificadas.")
            st.rerun()

        if st.button("🎯 Simular Ataque (Demo 4 Fases)", width="stretch"):
            with st.spinner("Ejecutando simulación Purple Team..."):
                res = run_purple_team_replay(
                    db_path=db_path,
                    attacker_ip="192.168.1.214",
                    target_ip="192.168.1.10",
                    auto_triage=True,
                    use_llm=(selected_provider != "heuristic"),
                )
            st.toast(f"Simulación completada: {res['alerts_injected']} fases detectadas.")
            st.rerun()

        ens_md = build_ens_markdown_report(db_path=db_path, config_path=DEFAULT_CONFIG_PATH)
        st.download_button(
            label="📄 Descargar Informe ENS (.md)",
            data=ens_md.encode("utf-8"),
            file_name=f"informe_auditoria_ENS_{site_id}.md",
            mime="text/markdown",
            width="stretch",
        )

    # --- CABECERA EJECUTIVA (HERO POSTURE BANNER) ---
    kpis = compute_soc_kpis(db_path=db_path)
    alerts_all = fetch_alerts(db_path=db_path, status=None, limit=200)
    alerts_by_id = {int(a["id"]): a for a in alerts_all if a.get("id") is not None}

    cost_badge = (
        "🟠 API Externa Activa"
        if selected_provider == "enterprise_api"
        else "🔒 100 % Soberano · Coste: 0,00 €"
    )
    if int(kpis["pending_actions"]) > 0:
        posture_html = (
            f'<div class="soc-posture-alert">⚠️ <strong>ATENCIÓN REQUERIDA:</strong> '
            f'Hay <strong>{kpis["pending_actions"]} amenaza(s) aislada(s)</strong> esperando tu '
            f'autorización humana para aplicar el bloqueo definitivo.</div>'
        )
    else:
        posture_html = (
            '<div class="soc-posture-ok">✅ <strong>INFRAESTRUCTURA PROTEGIDA:</strong> '
            'No hay incidentes críticos pendientes de firma humana en este momento.</div>'
        )

    st.markdown(
        f"""
        <div class="soc-hero">
            <div class="soc-hero-top">
                <div>
                    <div class="soc-title">🛡️ Centro de Operaciones Autónomo — {html.escape(site_id)}</div>
                    <div style="color:#94A3B8;font-size:0.88rem;margin-top:2px;">
                        Supervisión Zero-Touch Tier-1 · Control Human-in-the-Loop · Conformidad ENS (RD 311/2022)
                    </div>
                </div>
                <div class="soc-pill-cost">{cost_badge}</div>
            </div>
            {posture_html}
        </div>
        """,
        unsafe_allow_html=True,
    )

    # --- TARJETAS KPI RESPONSIVAS ---
    st.markdown(
        f"""
        <div class="kpi-grid">
            <div class="kpi-card">
                <div class="kpi-label">Incidentes Detectados</div>
                <div class="kpi-value">{kpis["total_alerts"]}</div>
                <div class="kpi-sub">Analizados por ML + Reglas MITRE</div>
            </div>
            <div class="kpi-card" style="border-top: 3px solid #EF4444;">
                <div class="kpi-label">Amenazas Altas / Críticas</div>
                <div class="kpi-value" style="color:#FCA5A5;">{kpis["high_critical"]}</div>
                <div class="kpi-sub">Requieren atención prioritaria</div>
            </div>
            <div class="kpi-card" style="border-top: 3px solid #10B981;">
                <div class="kpi-label">Automatización Tier-1</div>
                <div class="kpi-value" style="color:#6EE7B7;">{kpis["automation_rate"]}%</div>
                <div class="kpi-sub">Triaje sin intervención manual</div>
            </div>
            <div class="kpi-card" style="border-top: 3px solid #F59E0B;">
                <div class="kpi-label">Pendientes de Tu Firma</div>
                <div class="kpi-value" style="color:#FCD34D;">{kpis["pending_actions"]}</div>
                <div class="kpi-sub">Bloqueados hasta aprobación humana</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # --- 4 PESTAÑAS CLARAS Y GUIADAS ---
    tab_cmd, tab_forensic, tab_history, tab_copilot = st.tabs(
        [
            f"🚨 Centro de Mando ({kpis['pending_actions']})",
            "🔍 Investigación Forense",
            "📊 Historial y Auditoría",
            "💬 Copiloto IA & Informe ENS",
        ]
    )

    # TAB 1: CENTRO DE MANDO HUMAN-IN-THE-LOOP
    with tab_cmd:
        pending_list = fetch_proposed_actions(db_path=db_path, approval_status="PENDING")
        if not pending_list:
            st.success(
                "🎉 **Bandeja limpia:** Todas las alertas han sido gestionadas. "
                "Si quieres probar cómo responde el SOC ante un ataque real, pulsa "
                "**🎯 Simular Ataque (Demo 4 Fases)** en el menú de la izquierda."
            )
        else:
            st.markdown(
                "#### Decisiones pendientes de autorización\n"
                "La IA ya ha diagnosticado estas amenazas y ha preparado la regla de defensa. "
                "**Nada se aplica en tu red hasta que pulses Autorizar.**"
            )
            for act in pending_list:
                linked_alert = alerts_by_id.get(int(act["alert_id"]), {})
                human_title, human_desc = _translate_mitre(linked_alert.get("mitre_technique"))
                sev_badge = _severity_badge(linked_alert.get("severity"))
                target_ip = html.escape(str(act["target_ip"]))
                victim_ip = html.escape(str(linked_alert.get("dst_ip_sample") or "Red Interna"))
                timestamp = html.escape(str(linked_alert.get("timestamp") or act["created_at"]))

                st.markdown(
                    f"""
                    <div class="threat-card">
                        <div class="threat-header">
                            <div class="threat-title">#{act["id"]} · {html.escape(human_title)}</div>
                            <div>{sev_badge}</div>
                        </div>
                        <div class="threat-meta">
                            <strong>Origen sospechoso:</strong> <code>{target_ip}</code> &nbsp;→&nbsp;
                            <strong>Destino:</strong> <code>{victim_ip}</code> &nbsp;·&nbsp;
                            <strong>Hora:</strong> {timestamp}
                        </div>
                        <div class="threat-desc">{html.escape(human_desc)}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

                with st.expander(f"🔎 Ver diagnóstico técnico y comando propuesto (#{act['id']})"):
                    st.write(f"**Diagnóstico del Analista IA:** {act['rationale']}")
                    st.code(act["command_preview"], language="bash")

                c_app, c_rej, _ = st.columns([1.2, 1.2, 2.6])
                with c_app:
                    if st.button(
                        "✅ Autorizar Bloqueo",
                        key=f"approve_{act['id']}",
                        type="primary",
                        width="stretch",
                    ):
                        msg = apply_human_decision(int(act["id"]), "APPROVED", db_path=db_path)
                        st.toast(msg)
                        st.rerun()
                with c_rej:
                    if st.button(
                        "❌ Descartar (Falso Positivo)",
                        key=f"reject_{act['id']}",
                        width="stretch",
                    ):
                        msg = apply_human_decision(int(act["id"]), "REJECTED", db_path=db_path)
                        st.toast(msg)
                        st.rerun()
                st.write("")

    # TAB 2: INVESTIGACIÓN FORENSE (THREAT HUNTER)
    with tab_forensic:
        st.markdown("#### Reconstrucción de Cadena de Ataque (Threat Hunter)")
        st.caption(
            "Selecciona una dirección IP detectada para correlacionar todas sus fases de ataque, "
            "detectar persistencia (beaconing) y evaluar el nivel de compromiso."
        )

        candidate_ips = sorted({str(a["src_ip"]) for a in alerts_all if a.get("src_ip")})
        col_sel, col_btn = st.columns([2.5, 1.2])
        with col_sel:
            target_hunt_ip = st.selectbox(
                "Dirección IP a investigar",
                options=candidate_ips or ["192.168.1.99"],
                label_visibility="collapsed",
            )
        with col_btn:
            run_hunt_clicked = st.button(
                "🔍 Investigar IP Seleccionada",
                type="primary",
                width="stretch",
            )

        if run_hunt_clicked or candidate_ips:
            report = asyncio.run(
                run_threat_hunt(
                    ip=target_hunt_ip,
                    deps=deps,
                    use_llm=(selected_provider != "heuristic"),
                )
            )
            m1, m2, m3 = st.columns(3)
            m1.metric("Nivel de Riesgo", report.risk_level)
            m2.metric("Confianza de Compromiso", f"{report.compromise_confidence}%")
            m3.metric("Persistencia / Beaconing", "Detectado" if report.beaconing_detected else "No")

            st.markdown("**Fases de ataque reconstruidas:**")
            steps_html = " ".join(
                f'<span style="background:#1E293B;border:1px solid #38BDF8;color:#E0F2FE;'
                f'padding:6px 12px;border-radius:8px;display:inline-block;margin:3px 4px 3px 0;'
                f'font-size:0.85rem;">{i + 1}. {html.escape(step)}</span>'
                for i, step in enumerate(report.attack_chain)
            )
            st.markdown(steps_html, unsafe_allow_html=True)
            st.info(f"**Conclusión Forense:** {report.forensic_findings}")
            st.success(f"**Recomendación al Operador:** {report.recommended_next_step}")

    # TAB 3: HISTORIAL DE INCIDENTES Y AUDITORÍA SOAR
    with tab_history:
        st.markdown("#### Registro Completo de Eventos y Trazabilidad ENS")
        f1, f2 = st.columns(2)
        with f1:
            sev_filter = st.selectbox(
                "Filtrar por Severidad",
                options=["TODAS", "CRITICAL", "HIGH", "MEDIUM", "LOW"],
            )
        with f2:
            status_filter = st.selectbox(
                "Filtrar por Estado",
                options=["TODOS", "NEW", "TRIAGED", "RESOLVED", "FALSE_POSITIVE"],
            )

        filtered = alerts_all
        if sev_filter != "TODOS" and sev_filter != "TODAS":
            filtered = [a for a in filtered if (a.get("severity") or "").upper() == sev_filter]
        if status_filter != "TODOS":
            filtered = [a for a in filtered if (a.get("status") or "").upper() == status_filter]

        if filtered:
            df = pd.DataFrame(filtered)
            cols = [
                c
                for c in [
                    "id",
                    "timestamp",
                    "src_ip",
                    "dst_ip_sample",
                    "severity",
                    "mitre_technique",
                    "status",
                    "agent_summary",
                ]
                if c in df.columns
            ]
            st.dataframe(df[cols], width="stretch", hide_index=True)
        else:
            st.info("No hay alertas que coincidan con los filtros seleccionados.")

        st.markdown("#### Bitácora de Decisiones Human-in-the-Loop")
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

    # TAB 4: COPILOTO IA & INFORME ENS
    with tab_copilot:
        col_chat, col_report = st.columns([1.3, 1.0])

        with col_chat:
            st.markdown("#### 💬 Asistente Ejecutivo SOC")
            st.caption("Pregunta en español natural sobre el estado de tu red o las alertas detectadas.")

            if "soc_messages" not in st.session_state:
                st.session_state.soc_messages = [
                    {
                        "role": "assistant",
                        "content": _instant_executive_summary(kpis, site_id),
                    }
                ]

            q1, q2 = st.columns(2)
            quick_prompt: str | None = None
            with q1:
                if st.button("📌 Resumir amenazas críticas", width="stretch"):
                    quick_prompt = "Resume de forma clara qué amenazas críticas o altas se han detectado y qué IP las originó."
            with q2:
                if st.button("🛡️ ¿Qué debo aprobar ahora?", width="stretch"):
                    quick_prompt = "Explica qué bloqueos están pendientes de mi aprobación y si es seguro autorizarlos."

            for msg in st.session_state.soc_messages:
                st.chat_message(msg["role"]).write(msg["content"])

            user_input = st.chat_input("Escribe tu consulta (ej. ¿Qué hizo la IP 192.168.1.214?)...")
            active_prompt = quick_prompt or user_input

            if active_prompt:
                st.session_state.soc_messages.append({"role": "user", "content": active_prompt})
                st.chat_message("user").write(active_prompt)
                try:
                    if selected_provider == "heuristic":
                        raise RuntimeError("Modo determinista")
                    with st.spinner("Consultando base de datos del SOC..."):
                        answer = asyncio.run(ask_assistant(active_prompt, deps=deps))
                except Exception:
                    answer = (
                        f"En **{site_id}** se han registrado **{kpis['total_alerts']} alertas** "
                        f"({kpis['high_critical']} críticas/altas) y quedan **{kpis['pending_actions']} "
                        "propuestas de contención** pendientes de tu firma en el Centro de Mando."
                    )
                st.session_state.soc_messages.append({"role": "assistant", "content": answer})
                st.rerun()

        with col_report:
            st.markdown("#### 📑 Vista Previa Informe ENS (RD 311/2022)")
            st.caption("Documento listo para auditoría externa o entrega al cliente.")
            with st.container(height=420, border=True):
                st.markdown(ens_md)


if __name__ == "__main__":
    render_dashboard()

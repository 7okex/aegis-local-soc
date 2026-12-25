"""Consola Operativa Aegis SOC — Orquestación Streamlit y re-exports compatibles."""

from __future__ import annotations

import asyncio

import pandas as pd
import streamlit as st

from src.db.database import ensure_schema, init_db
from src.ui.capture import (
    _decode_cli_bytes,
    _detect_network_interfaces,
    _run_live_tshark_capture,
)
from src.ui.charts import (
    _render_8_features_chart,
    _render_anomaly_timeline_chart,
    _render_mitre_altair_chart,
)
from src.ui.pipeline import (
    _classify_alert_deterministic,
    _generate_d3fend_soar_payload,
    _parse_features_vector,
    _upgrade_pending_soar_to_d3fend,
    enrich_triaged_alerts_with_cti,
    run_autonomous_triage_pipeline,
    run_stage2_triage,
)
from src.ui.queries import (
    DEFAULT_DB_PATH,
    KNOWN_DEVICES_PATH,
    MODEL_PATH,
    SETTINGS_PATH,
    _log_audit,
    apply_human_decision,
    compute_soc_kpis,
    fetch_alerts,
    fetch_audit_logs,
    fetch_proposed_actions,
    load_settings,
)
from src.ui.styles import _inject_clean_ui_css

__all__ = [
    "DEFAULT_DB_PATH",
    "SETTINGS_PATH",
    "KNOWN_DEVICES_PATH",
    "MODEL_PATH",
    "ensure_schema",
    "init_db",
    "load_settings",
    "_log_audit",
    "fetch_alerts",
    "fetch_proposed_actions",
    "fetch_audit_logs",
    "compute_soc_kpis",
    "apply_human_decision",
    "enrich_triaged_alerts_with_cti",
    "_parse_features_vector",
    "_classify_alert_deterministic",
    "_generate_d3fend_soar_payload",
    "run_autonomous_triage_pipeline",
    "run_stage2_triage",
    "_upgrade_pending_soar_to_d3fend",
    "_decode_cli_bytes",
    "_detect_network_interfaces",
    "_run_live_tshark_capture",
    "_inject_clean_ui_css",
    "_render_mitre_altair_chart",
    "_render_anomaly_timeline_chart",
    "_render_8_features_chart",
    "main",
]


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

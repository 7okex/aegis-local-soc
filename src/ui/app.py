"""Consola Táctica Multi-Cliente para Local Agentic SOC (Gobierno Human-in-the-Loop y ENS)."""

from __future__ import annotations

import asyncio
import os
import sqlite3
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

from scripts.export_incident_report import build_ens_markdown_report
from scripts.purple_team_sim import run_purple_team_replay
from src.agents.assistant_agent import ask_assistant, generate_briefing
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


def _fallback_briefing(kpis: dict[str, int | float], site_id: str) -> str:
    return (
        f"**Briefing Ejecutivo — {site_id}**\n\n"
        f"- **Alertas analizadas:** {kpis['total_alerts']} "
        f"({kpis['high_critical']} de severidad Alta/Crítica).\n"
        f"- **Tasa de triaje autónomo Tier-1:** {kpis['automation_rate']}%.\n"
        f"- **Contenciones en espera de firma humana:** {kpis['pending_actions']}.\n\n"
        "Revisa la pestaña **Cola de Contención** para autorizar o descartar bloqueos."
    )


def render_dashboard() -> None:
    """Renderiza la interfaz completa de Streamlit."""
    st.set_page_config(
        page_title="Local Agentic SOC — Consola MSSP & Auditoría ENS",
        page_icon="🛡️",
        layout="wide",
    )

    cfg = load_soc_settings(DEFAULT_CONFIG_PATH) if Path(DEFAULT_CONFIG_PATH).is_file() else {}
    default_db = str(cfg.get("database", {}).get("db_path", DEFAULT_DB_PATH))
    default_site = str(cfg.get("tenant", {}).get("site_id", "Cliente-Auditado-01"))
    enforcement_mode = str(cfg.get("enforcement", {}).get("mode", "SIMULATED"))

    with st.sidebar:
        st.header("🏛️ Gobierno MSSP / ENS")
        site_id = st.selectbox(
            "Sede / Cliente Auditado",
            options=[default_site, "Sede-Madrid-Central", "Planta-Industrial-Bcn"],
            index=0,
        )
        current_provider = get_active_provider_name(DEFAULT_CONFIG_PATH)
        provider_options = ["ollama", "vllm", "enterprise_api", "heuristic"]
        default_idx = (
            provider_options.index(current_provider)
            if current_provider in provider_options
            else 0
        )
        selected_provider = st.selectbox(
            "Motor de Inferencia Agéntica",
            options=provider_options,
            index=default_idx,
        )
        os.environ["SOC_LLM_PROVIDER"] = selected_provider

        db_path = st.text_input("Ruta Base de Datos SQLite", value=default_db)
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
        st.caption(f"Modo SOAR: **{enforcement_mode}** | Motor: **{selected_provider}**")

        if st.button("⚡ Ejecutar Triaje Autónomo (NEW)", use_container_width=True):
            use_llm = selected_provider != "heuristic"
            processed = asyncio.run(process_pending_alerts(deps=deps, use_llm=use_llm))
            st.success(f"Triaje completado: {processed} alerta(s) procesadas.")
            st.rerun()

        ens_md = build_ens_markdown_report(db_path=db_path, config_path=DEFAULT_CONFIG_PATH)
        st.download_button(
            label="📄 Exportar Informe ENS (.md)",
            data=ens_md.encode("utf-8"),
            file_name=f"informe_ENS_{site_id}.md",
            mime="text/markdown",
            use_container_width=True,
        )

    st.title(f"🛡️ Local Agentic SOC — {site_id}")
    st.caption(
        "Supervisión Autónoma Tier-1 (Zero-Touch) + Validación Human-in-the-Loop | "
        "Conformidad ENS (RD 311/2022) y RGPD"
    )

    kpis = compute_soc_kpis(db_path=db_path)
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Incidentes Totales", kpis["total_alerts"])
    c2.metric("Severidad Alta / Crítica", kpis["high_critical"])
    c3.metric("Automatización Tier-1", f"{kpis['automation_rate']}%")
    c4.metric("Pendientes Firma Humana", kpis["pending_actions"])

    tab_hitl, tab_hunter, tab_copilot = st.tabs(
        [
            "🚨 Cola de Contención (Human-in-the-Loop)",
            "🕵️ Purple Team & Threat Hunter",
            "📋 Incidentes & Copiloto SOC",
        ]
    )

    with tab_hitl:
        st.subheader("Propuestas de Mitigación Pendientes de Autorización")
        pending_list = fetch_proposed_actions(db_path=db_path, approval_status="PENDING")
        if not pending_list:
            st.info("No hay acciones de bloqueo pendientes de aprobación en este momento.")
        else:
            for act in pending_list:
                with st.container(border=True):
                    col_info, col_btns = st.columns([3, 1])
                    with col_info:
                        st.markdown(
                            f"**Acción #{act['id']}** | Tipo: `{act['action_type']}` | "
                            f"Objetivo: `{act['target_ip']}` (Alerta #{act['alert_id']})"
                        )
                        st.code(act["command_preview"], language="bash")
                        st.caption(act["rationale"])
                    with col_btns:
                        if st.button(
                            "✅ Aprobar",
                            key=f"approve_{act['id']}",
                            use_container_width=True,
                        ):
                            msg = apply_human_decision(int(act["id"]), "APPROVED", db_path=db_path)
                            st.toast(msg)
                            st.rerun()
                        if st.button(
                            "❌ Rechazar",
                            key=f"reject_{act['id']}",
                            use_container_width=True,
                        ):
                            msg = apply_human_decision(int(act["id"]), "REJECTED", db_path=db_path)
                            st.toast(msg)
                            st.rerun()

        st.subheader("Historial Auditado de Acciones SOAR")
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
                use_container_width=True,
                hide_index=True,
            )

    with tab_hunter:
        col_sim, col_forensic = st.columns(2)
        with col_sim:
            st.subheader("Simulador Purple Team (Kill-Chain MITRE)")
            sim_attacker = st.text_input("IP Atacante Simulada", value="192.168.1.214")
            sim_target = st.text_input("IP Víctima Interna", value="192.168.1.10")
            if st.button("🎯 Lanzar Simulación 4 Fases + Triaje", use_container_width=True):
                res = run_purple_team_replay(
                    db_path=db_path,
                    attacker_ip=sim_attacker.strip(),
                    target_ip=sim_target.strip(),
                    auto_triage=True,
                    use_llm=(selected_provider != "heuristic"),
                )
                st.success(
                    f"Inyectadas {res['alerts_injected']} fases y triadas "
                    f"{res['alerts_triaged']} alertas."
                )
                st.rerun()

        with col_forensic:
            st.subheader("Sub-Agente Threat Hunter (Correlación Forense)")
            alerts_now = fetch_alerts(db_path=db_path, status=None, limit=100)
            candidate_ips = sorted({str(a["src_ip"]) for a in alerts_now if a.get("src_ip")})
            target_hunt_ip = st.selectbox(
                "Seleccionar IP a investigar",
                options=candidate_ips or ["192.168.1.99"],
            )
            if st.button("🔍 Ejecutar Investigación Forense", use_container_width=True):
                report = asyncio.run(
                    run_threat_hunt(
                        ip=target_hunt_ip,
                        deps=deps,
                        use_llm=(selected_provider != "heuristic"),
                    )
                )
                st.markdown(
                    f"**Riesgo:** `{report.risk_level}` | "
                    f"**Confianza compromiso:** `{report.compromise_confidence}%` | "
                    f"**Beaconing:** `{'Sí' if report.beaconing_detected else 'No'}`"
                )
                st.write("**Cadena de ataque:**", " → ".join(report.attack_chain))
                st.info(report.forensic_findings)
                st.caption(f"Siguiente paso recomendado: {report.recommended_next_step}")

    with tab_copilot:
        col_table, col_chat = st.columns([1.35, 1.0])
        with col_table:
            st.subheader("Registro de Alertas Detectadas")
            alerts_rows = fetch_alerts(db_path=db_path, status=None, limit=100)
            if alerts_rows:
                df = pd.DataFrame(alerts_rows)
                cols = [
                    c
                    for c in [
                        "id",
                        "timestamp",
                        "src_ip",
                        "severity",
                        "mitre_technique",
                        "status",
                        "agent_summary",
                    ]
                    if c in df.columns
                ]
                st.dataframe(df[cols], use_container_width=True, hide_index=True)
            else:
                st.info("No hay alertas registradas en la base de datos.")

        with col_chat:
            st.subheader("💬 Copiloto SOC (Consulta Natural)")
            if "soc_messages" not in st.session_state:
                try:
                    if selected_provider == "heuristic":
                        raise RuntimeError("Modo heurístico activo")
                    brief = asyncio.run(generate_briefing(deps=deps))
                except Exception:
                    brief = _fallback_briefing(kpis, site_id)
                st.session_state.soc_messages = [{"role": "assistant", "content": brief}]

            for msg in st.session_state.soc_messages:
                st.chat_message(msg["role"]).write(msg["content"])

            if prompt := st.chat_input("Ej. ¿Qué actividad crítica se ha detectado hoy?"):
                st.session_state.soc_messages.append({"role": "user", "content": prompt})
                st.chat_message("user").write(prompt)
                try:
                    if selected_provider == "heuristic":
                        raise RuntimeError("Modo heurístico activo")
                    answer = asyncio.run(ask_assistant(prompt, deps=deps))
                except Exception:
                    answer = (
                        f"Consulta registrada en modo determinista ({selected_provider}). "
                        f"Actualmente existen {kpis['total_alerts']} alertas "
                        f"({kpis['high_critical']} críticas/altas) y "
                        f"{kpis['pending_actions']} acciones pendientes de firma."
                    )
                st.session_state.soc_messages.append({"role": "assistant", "content": answer})
                st.chat_message("assistant").write(answer)


if __name__ == "__main__":
    render_dashboard()

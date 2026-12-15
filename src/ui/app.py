"""Consola Visual SOC en Streamlit (Human-in-the-Loop + Copiloto SOC Local)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

# Garantiza resolución de `src.*` al lanzar `streamlit run src/ui/app.py`
_PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

import pandas as pd
import streamlit as st

from src.agents.assistant_agent import (
    ask_assistant,
    assistant_agent,
    generate_briefing,
)
from src.agents.llm_provider import SOCDependencies, load_soc_dependencies
from src.db.database import fetch_alerts, fetch_proposed_actions, init_db
from src.enforcement.firewall import FirewallEnforcer

DEFAULT_CONFIG_PATH = "config/settings.yaml"
_HIGH_SEVERITIES = frozenset({"HIGH", "CRITICAL"})


def compute_kpi_metrics(
    alerts: list[dict[str, Any]],
    pending_actions: list[dict[str, Any]],
) -> tuple[int, int, int]:
    """Calcula las 3 métricas KPI principales del SOC."""
    total_alerts = len(alerts)
    high_critical = sum(
        1 for alert in alerts if str(alert.get("severity") or "").upper() in _HIGH_SEVERITIES
    )
    pending_count = len(pending_actions)
    return total_alerts, high_critical, pending_count


def _build_alerts_dataframe(alerts: list[dict[str, Any]]) -> pd.DataFrame:
    """Formatea los registros SQLite de alertas para la tabla visual."""
    rows = [
        {
            "ID": alert.get("id"),
            "Timestamp (UTC)": alert.get("timestamp"),
            "IP Origen": alert.get("src_ip"),
            "IP Destino": alert.get("dst_ip_sample") or "-",
            "Score ML": alert.get("anomaly_score"),
            "Estado": alert.get("status"),
            "Severidad": alert.get("severity") or "SIN ASIGNAR",
            "Técnica MITRE ATT&CK": alert.get("mitre_technique") or "-",
            "Resumen del Agente": alert.get("agent_summary") or "-",
        }
        for alert in alerts
    ]
    return pd.DataFrame(rows)


def _render_sidebar(deps: SOCDependencies, enforcer: FirewallEnforcer) -> None:
    """Renderiza el panel lateral con estado del sistema y controles globales."""
    with st.sidebar:
        st.header("Configuración Local")
        st.markdown(f"- **Modo Enforcement:** `{enforcer.mode}`")
        st.markdown(f"- **Backend Firewall:** `{enforcer.firewall_backend}`")
        st.markdown("- **Inferencia LLM:** `Ollama Local (127.0.0.1:11434)`")
        st.markdown(f"- **Base de datos:** `{deps.db_path}` (`WAL`)")

        if st.button("Actualizar datos", width="stretch"):
            st.rerun()

        with st.expander("IPs Protegidas (Whitelist)", expanded=False):
            for ip in deps.whitelist_ips:
                st.code(ip, language=None)


def _render_kpis(
    alerts: list[dict[str, Any]],
    pending_actions: list[dict[str, Any]],
) -> None:
    """Renderiza la cabecera con las 3 métricas KPI requeridas."""
    total_alerts, high_critical, pending_count = compute_kpi_metrics(alerts, pending_actions)
    col1, col2, col3 = st.columns(3)
    col1.metric("Alertas Totales", total_alerts)
    col2.metric("Severidad Alta / Crítica", high_critical)
    col3.metric("Bloqueos Pendientes de Aprobación", pending_count)


def _render_hitl_queue(
    pending_actions: list[dict[str, Any]],
    all_actions: list[dict[str, Any]],
    enforcer: FirewallEnforcer,
) -> None:
    """Renderiza la cola Human-in-the-Loop y el historial de acciones procesadas."""
    st.subheader("Cola Human-in-the-Loop (Acciones PENDING)")

    feedback = st.session_state.pop("enforcement_feedback", None)
    if feedback:
        level, msg = feedback
        if level == "success":
            st.success(msg)
        elif level == "info":
            st.info(msg)
        else:
            st.error(msg)

    if not pending_actions:
        st.info("No hay propuestas de contención pendientes de aprobación humana.")
    else:
        for action in pending_actions:
            action_id = int(action["id"])
            with st.container(border=True):
                st.markdown(
                    f"**Propuesta #{action_id}** · Alerta `#{action['alert_id']}` · "
                    f"Acción: `{action['action_type']}` · Objetivo: `{action['target_ip']}`"
                )
                st.caption(f"Creada: {action['created_at']} · Modo activo: {enforcer.mode}")
                st.code(str(action["command_preview"]), language="bash")
                st.markdown(f"**Justificación:** {action['rationale']}")

                btn_approve, btn_reject = st.columns(2)
                if btn_approve.button(
                    "Aprobar y Ejecutar (Simulado)",
                    key=f"approve_{action_id}",
                    type="primary",
                    width="stretch",
                ):
                    result = enforcer.approve_and_execute(action_id)
                    level = "success" if result.success else "error"
                    st.session_state["enforcement_feedback"] = (level, result.message)
                    st.rerun()

                if btn_reject.button(
                    "Descartar",
                    key=f"reject_{action_id}",
                    type="secondary",
                    width="stretch",
                ):
                    result = enforcer.reject_action(action_id)
                    level = "info" if result.success else "error"
                    st.session_state["enforcement_feedback"] = (level, result.message)
                    st.rerun()

    processed_actions = [a for a in all_actions if a.get("approval_status") != "PENDING"]
    if processed_actions:
        with st.expander(f"Historial de acciones procesadas ({len(processed_actions)})"):
            history_df = pd.DataFrame(
                [
                    {
                        "ID": item.get("id"),
                        "Alerta": item.get("alert_id"),
                        "Acción": item.get("action_type"),
                        "IP Objetivo": item.get("target_ip"),
                        "Estado": item.get("approval_status"),
                        "Ejecutada (UTC)": item.get("executed_at") or "-",
                        "Comando": item.get("command_preview"),
                    }
                    for item in processed_actions
                ]
            )
            st.dataframe(history_df, width="stretch", hide_index=True)


def _render_alerts_table(alerts: list[dict[str, Any]]) -> None:
    """Renderiza la tabla de incidentes analizados y el detalle completo por alerta."""
    st.subheader("Incidentes y Alertas Analizadas")

    if not alerts:
        st.info("No hay alertas registradas en `data/soc.db`.")
        return

    filter_option = st.selectbox(
        "Filtrar incidentes",
        options=["Todas", "Solo TRIAGED", "Solo NEW", "Solo HIGH / CRITICAL"],
        index=0,
    )

    filtered = alerts
    if filter_option == "Solo TRIAGED":
        filtered = [a for a in alerts if a.get("status") == "TRIAGED"]
    elif filter_option == "Solo NEW":
        filtered = [a for a in alerts if a.get("status") == "NEW"]
    elif filter_option == "Solo HIGH / CRITICAL":
        filtered = [
            a for a in alerts if str(a.get("severity") or "").upper() in _HIGH_SEVERITIES
        ]

    if not filtered:
        st.warning("No existen alertas que coincidan con el filtro seleccionado.")
        return

    df = _build_alerts_dataframe(filtered)
    st.dataframe(df, width="stretch", hide_index=True)

    with st.expander("Inspeccionar detalle técnico de alertas"):
        for alert in filtered[:20]:
            st.markdown(
                f"**Alerta #{alert['id']}** (`{alert['src_ip']}` → "
                f"`{alert.get('dst_ip_sample') or '-'}`) · "
                f"Estado: `{alert['status']}` · Severidad: `{alert.get('severity') or 'N/A'}`"
            )
            st.markdown(f"- **MITRE ATT&CK:** {alert.get('mitre_technique') or 'Pendiente'}")
            st.markdown(f"- **Resumen:** {alert.get('agent_summary') or 'Pendiente de triaje'}")
            try:
                features = json.loads(str(alert.get("features_json") or "{}"))
            except json.JSONDecodeError:
                features = {}
            if features:
                st.json(features, expanded=False)


def _ensure_initial_briefing(deps: SOCDependencies) -> None:
    """Genera el briefing ejecutivo automático una sola vez al abrir la sesión."""
    if st.session_state.get("briefing_initialized", False):
        return

    try:
        with st.spinner("Generando briefing ejecutivo SOC con Ollama local..."):
            briefing = generate_briefing(agent=assistant_agent, deps=deps)
        st.session_state["briefing_text"] = briefing
        st.session_state["briefing_error"] = None
    except Exception as exc:  # noqa: BLE001
        st.session_state["briefing_text"] = None
        st.session_state["briefing_error"] = (
            f"No se pudo generar el briefing automático desde Ollama local: {exc}"
        )
    finally:
        st.session_state["briefing_initialized"] = True


def _render_copilot_panel(deps: SOCDependencies) -> None:
    """Renderiza el panel derecho con el briefing inicial y el chat en vivo sobre data/soc.db."""
    st.subheader("Copiloto SOC (Ollama Local)")

    if "chat_messages" not in st.session_state:
        st.session_state["chat_messages"] = []
    if "assistant_history" not in st.session_state:
        st.session_state["assistant_history"] = None

    _ensure_initial_briefing(deps)

    header_col, refresh_col = st.columns([3, 1])
    header_col.markdown("**Briefing Ejecutivo Inicial**")
    if refresh_col.button("Regenerar", key="regen_briefing", width="stretch"):
        st.session_state["briefing_initialized"] = False
        st.rerun()

    if st.session_state.get("briefing_error"):
        st.warning(str(st.session_state["briefing_error"]))
    elif st.session_state.get("briefing_text"):
        with st.container(border=True):
            st.markdown(str(st.session_state["briefing_text"]))

    st.markdown("**Consulta en Vivo sobre `data/soc.db`**")
    chat_box = st.container(height=360)
    with chat_box:
        if not st.session_state["chat_messages"]:
            st.caption(
                "Haz preguntas en español sobre alertas, IPs sospechosas, "
                "técnicas MITRE ATT&CK o estado de propuestas."
            )
        for msg in st.session_state["chat_messages"]:
            with st.chat_message(msg["role"]):
                st.markdown(msg["content"])

    user_prompt = st.chat_input(
        "Pregunta al Copiloto SOC (ej. ¿Qué hizo la IP 192.168.1.99?)",
        key="soc_chat_input",
    )
    if user_prompt:
        st.session_state["chat_messages"].append({"role": "user", "content": user_prompt})
        with chat_box:
            with st.chat_message("user"):
                st.markdown(user_prompt)
            with st.chat_message("assistant"):
                try:
                    with st.spinner("Consultando SQLite con Ollama local..."):
                        reply, updated_history = ask_assistant(
                            question=user_prompt,
                            message_history=st.session_state["assistant_history"],
                            agent=assistant_agent,
                            deps=deps,
                        )
                    st.session_state["assistant_history"] = updated_history
                except Exception as exc:  # noqa: BLE001
                    reply = (
                        "Error al consultar Ollama local. Verifica que el servicio esté activo "
                        f"en `127.0.0.1:11434`. Detalle: {exc}"
                    )
                st.markdown(reply)
        st.session_state["chat_messages"].append({"role": "assistant", "content": reply})


def main() -> None:
    """Punto de entrada principal de la Consola Visual SOC en Streamlit."""
    st.set_page_config(
        page_title="Local Agentic SOC",
        page_icon="🛡️",
        layout="wide",
    )

    deps = load_soc_dependencies(DEFAULT_CONFIG_PATH)
    init_db(deps.db_path)
    enforcer = FirewallEnforcer(config_path=DEFAULT_CONFIG_PATH)

    st.title("🛡️ Local Agentic SOC — Consola de Operaciones")
    st.caption(
        "Arquitectura Híbrida 100% Local · IsolationForest + PydanticAI/Ollama + "
        f"Enforcement `{enforcer.mode}`"
    )

    _render_sidebar(deps, enforcer)

    alerts = fetch_alerts(db_path=deps.db_path, limit=200)
    all_actions = fetch_proposed_actions(db_path=deps.db_path, approval_status=None)
    pending_actions = [a for a in all_actions if a.get("approval_status") == "PENDING"]

    _render_kpis(alerts, pending_actions)
    st.divider()

    left_col, right_col = st.columns([1.35, 1.0], gap="large")
    with left_col:
        _render_hitl_queue(pending_actions, all_actions, enforcer)
        st.divider()
        _render_alerts_table(alerts)

    with right_col:
        _render_copilot_panel(deps)


if __name__ == "__main__":
    main()

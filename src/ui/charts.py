"""Visualizaciones Altair de la consola operativa Aegis SOC."""

from __future__ import annotations

from typing import Any

import altair as alt
import pandas as pd
import streamlit as st

from src.ui.pipeline import _parse_features_vector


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

"""Estilos CSS de la consola operativa Aegis SOC."""

from __future__ import annotations

import streamlit as st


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

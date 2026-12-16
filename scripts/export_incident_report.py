"""Generador de Informes Ejecutivos de Auditoría SOC (Markdown y PDF) alineados con ENS y RGPD."""

from __future__ import annotations

import argparse
import asyncio
import sqlite3
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from src.agents.hunter_agent import run_threat_hunt
from src.agents.llm_provider import (
    get_active_provider_name,
    load_soc_dependencies,
    load_soc_settings,
)
from src.agents.tools import SOCDependencies
from src.db.database import DEFAULT_DB_PATH, fetch_alerts, fetch_proposed_actions, init_db


def _count_status(db_path: str) -> dict[str, int]:
    conn = sqlite3.connect(db_path, timeout=10.0)
    try:
        rows = conn.execute("SELECT status, COUNT(*) FROM alerts GROUP BY status").fetchall()
        return {str(r[0]): int(r[1]) for r in rows}
    finally:
        conn.close()


def build_ens_markdown_report(
    db_path: str = DEFAULT_DB_PATH,
    config_path: str = "config/settings.yaml",
) -> str:
    """Construye el contenido Markdown completo del informe ejecutivo de auditoría SOC."""
    init_db(db_path)
    cfg = load_soc_settings(config_path) if Path(config_path).is_file() else {}
    tenant_cfg = cfg.get("tenant", {})
    enf_cfg = cfg.get("enforcement", {})

    site_id = str(tenant_cfg.get("site_id", "Cliente-Auditado-01"))
    operator_role = str(tenant_cfg.get("operator_role", "Auditor SOC Externo"))
    provider_mode = get_active_provider_name(config_path)
    enforcement_mode = str(enf_cfg.get("mode", "SIMULATED"))
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    alerts = fetch_alerts(db_path=db_path, status=None, limit=500)
    actions = fetch_proposed_actions(db_path=db_path, approval_status=None)
    status_counts = _count_status(db_path)

    total_alerts = len(alerts)
    triaged_or_resolved = sum(
        status_counts.get(st, 0) for st in ("TRIAGED", "RESOLVED", "FALSE_POSITIVE")
    )
    automation_rate = round((triaged_or_resolved / total_alerts) * 100, 1) if total_alerts else 100.0

    sev_counts = Counter(str(a.get("severity") or "UNCLASSIFIED") for a in alerts)
    mitre_counts = Counter(
        str(a["mitre_technique"]) for a in alerts if a.get("mitre_technique")
    )
    ip_counts = Counter(str(a["src_ip"]) for a in alerts if a.get("src_ip"))

    base_deps = (
        load_soc_dependencies(config_path)
        if Path(config_path).is_file()
        else SOCDependencies(db_path=db_path)
    )
    deps = SOCDependencies(
        db_path=db_path,
        known_devices_path=base_deps.known_devices_path,
        whitelist_ips=base_deps.whitelist_ips,
        audit_enabled=base_deps.audit_enabled,
    )

    lines: list[str] = [
        f"# Informe Ejecutivo de Seguridad y Auditoría SOC — {site_id}",
        "",
        "## 1. Metadatos de Gobierno y Soberanía del Dato",
        "",
        "| Parámetro de Auditoría | Valor Registrado |",
        "|---|---|",
        f"| **Entidad / Sede Auditada** | `{site_id}` |",
        f"| **Responsable de Supervisión** | {operator_role} |",
        f"| **Fecha de Emisión** | {generated_at} |",
        f"| **Motor de Inferencia Agéntica** | `{provider_mode}` |",
        f"| **Modo de Ejecución SOAR** | `{enforcement_mode}` (Validación Human-in-the-Loop obligatoria) |",
        "| **Marco Normativo** | Esquema Nacional de Seguridad (ENS — RD 311/2022) y RGPD |",
        "",
        "## 2. Indicadores Clave de Desempeño (KPIs — Automatización Tier-1)",
        "",
        "| Indicador Operativo | Métrica |",
        "|---|---|",
        f"| **Incidentes Detectados (ML + Reglas MITRE)** | {total_alerts} |",
        f"| **Tasa de Triaje Autónomo (Zero-Touch Tier-1)** | {automation_rate}% ({triaged_or_resolved}/{total_alerts}) |",
        f"| **Alertas Críticas / Altas** | {sev_counts.get('CRITICAL', 0)} CRITICAL / {sev_counts.get('HIGH', 0)} HIGH |",
        f"| **Contenciones Pendientes de Aprobación** | {sum(1 for x in actions if x.get('approval_status') == 'PENDING')} |",
        f"| **Contenciones Aprobadas / Ejecutadas** | {sum(1 for x in actions if x.get('approval_status') in {'APPROVED', 'EXECUTED'})} |",
        "",
        "## 3. Cobertura de Tácticas y Técnicas MITRE ATT&CK",
        "",
    ]

    if mitre_counts:
        lines.extend([
            "| Técnica MITRE ATT&CK | Detecciones |",
            "|---|---|",
        ])
        for tech, count in mitre_counts.most_common():
            lines.append(f"| {tech} | {count} |")
    else:
        lines.append("No se han clasificado técnicas MITRE ATT&CK en el periodo analizado.")

    lines.extend([
        "",
        "## 4. Correlación Forense (Sub-Agente Threat Hunter)",
        "",
    ])


    conn_h = sqlite3.connect(db_path, timeout=10.0)
    try:
        conn_h.row_factory = sqlite3.Row
        has_hf = conn_h.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='hunt_findings'"
        ).fetchone()
        hf_rows = (
            conn_h.execute(
                "SELECT id, hunt_type, suspect_ip, target_ip, beacon_count, "
                "mean_interval_sec, cv_jitter, mitre_technique, confidence "
                "FROM hunt_findings ORDER BY id DESC LIMIT 25"
            ).fetchall()
            if has_hf
            else []
        )
    finally:
        conn_h.close()

    if hf_rows:
        lines.extend([
            "### Hallazgos Proactivos de Caza (C2 Beaconing y Exfiltración DNS)",
            "",
            "| ID | Tipo de Caza | IP Sospechosa | Destino | Pulsos | Intervalo (s) | CV Jitter | Técnica MITRE | Confianza |",
            "|---|---|---|---|---|---|---|---|---|",
        ])
        for hf in hf_rows:
            lines.append(
                f"| {hf['id']} | `{hf['hunt_type']}` | `{hf['suspect_ip']}` | `{hf['target_ip']}` | "
                f"{hf['beacon_count']} | {hf['mean_interval_sec']} | {hf['cv_jitter']} | "
                f"{hf['mitre_technique']} | **{hf['confidence']}** |"
            )
        lines.append("")

    top_ips = [ip for ip, _ in ip_counts.most_common(3)]
    if top_ips:
        for ip in top_ips:
            hunt = asyncio.run(run_threat_hunt(ip=ip, deps=deps, use_llm=False))
            lines.extend([
                f"### Host Investigado: `{hunt.target_ip}` (Riesgo: **{hunt.risk_level}** | Confianza: {hunt.compromise_confidence}%)",
                f"- **Beaconing / Persistencia detectada:** {'Sí' if hunt.beaconing_detected else 'No'}",
                f"- **Cadena de ataque observada:** {', '.join(hunt.attack_chain)}",
                f"- **Hallazgos forenses:** {hunt.forensic_findings}",
                f"- **Recomendación al operador:** {hunt.recommended_next_step}",
                "",
            ])
    else:
        lines.extend(["Sin hosts sospechosos recurrentes en la base de datos.", ""])

    lines.extend([
        "## 5. Registro de Incidentes y Decisiones de Contención (Human-in-the-Loop)",
        "",
    ])

    if alerts:
        lines.extend([
            "| ID | Timestamp (UTC) | IP Origen | Severidad | Técnica MITRE | Estado | Diagnóstico del Agente |",
            "|---|---|---|---|---|---|---|",
        ])
        for a in alerts[:30]:
            summary = str(a.get("agent_summary") or "Pendiente de triaje").replace("|", "/")
            lines.append(
                f"| {a['id']} | {a['timestamp']} | `{a['src_ip']}` | "
                f"{a.get('severity') or '-'} | {a.get('mitre_technique') or '-'} | "
                f"{a['status']} | {summary} |"
            )
    else:
        lines.append("No hay alertas registradas.")

    lines.extend([
        "",
        "### Cola de Acciones SOAR Auditadas",
        "",
    ])

    if actions:
        lines.extend([
            "| Acción ID | Alerta ID | Tipo | IP Objetivo | Comando Propuesto | Estado Aprobación |",
            "|---|---|---|---|---|---|",
        ])
        for act in actions[:30]:
            lines.append(
                f"| {act['id']} | {act['alert_id']} | `{act['action_type']}` | "
                f"`{act['target_ip']}` | `{act['command_preview']}` | **{act['approval_status']}** |"
            )
    else:
        lines.append("No existen propuestas de contención registradas.")

    lines.extend([
        "",
        "## 6. Mapeo de Cumplimiento ENS (RD 311/2022) y RGPD",
        "",
        "- **[op.mon.1] Detección de intrusiones:** Supervisión continua híbrida (detección estadística no supervisada *Isolation Forest* + firmas deterministas MITRE ATT&CK).",
        "- **[op.mon.2] Sistema de métricas e indicadores:** Consolidación centralizada de severidad, tasa de automatización Tier-1 y tiempos de triaje en SQLite WAL.",
        "- **[op.exp.8] Registro de la actividad y control de cambios:** Toda acción de mitigación queda bloqueada en estado `PENDING` hasta recibir autorización explícita del operador humano, evitando bloqueos autónomos sobre infraestructura crítica (`whitelist_ips`).",
        "- **RGPD (Minimización y Soberanía):** El análisis de flujos opera sobre metadatos agregados de red sin inspección intrusiva de contenido personal y soporta ejecución 100 % local (`ollama` / `vllm`).",
        "",
    ])

    return "\n".join(lines)


def _pdf_escape(text: str) -> str:
    """Escapa caracteres especiales para cadenas PDF en codificación WinAnsi/Latin-1."""
    clean = (
        text.replace("—", "-")
        .replace("–", "-")
        .replace("•", "-")
        .replace("→", "->")
        .replace("€", "EUR")
    )
    encoded = clean.encode("latin-1", errors="replace").decode("latin-1")
    return encoded.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _wrap_text(text: str, max_chars: int = 88) -> list[str]:
    words = text.split()
    if not words:
        return [""]
    lines: list[str] = []
    current = words[0]
    for w in words[1:]:
        if len(current) + 1 + len(w) <= max_chars:
            current += " " + w
        else:
            lines.append(current)
            current = w
    lines.append(current)
    return lines


def build_ens_pdf_bytes(
    db_path: str = DEFAULT_DB_PATH,
    config_path: str = "config/settings.yaml",
) -> bytes:
    """Genera un documento PDF ejecutivo (A4 multipágina) listo para auditoría ENS."""
    md_text = build_ens_markdown_report(db_path=db_path, config_path=config_path)

    # Preparar líneas estructuradas (font_key, font_size, text, extra_space)
    styled_lines: list[tuple[str, int, str, int]] = []
    for raw in md_text.splitlines():
        line = raw.strip()
        if not line or set(line) <= {"|", "-", ":"}:
            continue
        cleaned = line.replace("**", "").replace("`", "")
        if cleaned.startswith("# "):
            styled_lines.append(("F2", 15, cleaned[2:], 8))
        elif cleaned.startswith("## "):
            styled_lines.append(("F2", 12, cleaned[3:], 6))
        elif cleaned.startswith("### "):
            styled_lines.append(("F2", 10, cleaned[4:], 4))
        elif cleaned.startswith("|"):
            cells = [c.strip() for c in cleaned.strip("|").split("|")]
            row_str = "  |  ".join(cells)
            for part in _wrap_text(row_str, max_chars=92):
                styled_lines.append(("F3", 8, part, 2))
        else:
            for part in _wrap_text(cleaned, max_chars=88):
                styled_lines.append(("F1", 10, part, 3))

    # Paginación A4 (595 x 842 pt)
    pages_ops: list[list[str]] = [[]]
    y = 785
    for font_key, size, txt, gap in styled_lines:
        if y < 60:
            pages_ops.append([])
            y = 785
        esc = _pdf_escape(txt)
        pages_ops[-1].append(f"BT /{font_key} {size} Tf 48 {y} Td ({esc}) Tj ET")
        y -= size + gap

    # Construcción de objetos PDF 1.4 estándar
    objects: list[str] = []
    # Obj 1: Catalog, Obj 2: Pages, Obj 3-5: Fuentes estándar Type1
    objects.append("<< /Type /Catalog /Pages 2 0 R >>")
    page_obj_nums = [6 + i * 2 for i in range(len(pages_ops))]
    kids_str = " ".join(f"{n} 0 R" for n in page_obj_nums)
    objects.append(f"<< /Type /Pages /Kids [{kids_str}] /Count {len(pages_ops)} >>")
    objects.append("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
    objects.append("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
    objects.append("<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")

    for idx, ops in enumerate(pages_ops):
        page_num = 6 + idx * 2
        content_num = page_num + 1
        footer = f"BT /F1 8 Tf 48 32 Td (Local Agentic SOC - Informe de Auditoria ENS RD 311/2022 - Pagina {idx + 1}/{len(pages_ops)}) Tj ET"
        stream_body = "\n".join(ops + [footer])
        stream_bytes = stream_body.encode("latin-1", errors="replace")
        page_dict = (
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> "
            f"/Contents {content_num} 0 R >>"
        )
        content_obj = f"<< /Length {len(stream_bytes)} >>\nstream\n{stream_body}\nendstream"
        objects.append(page_dict)
        objects.append(content_obj)

    pdf_parts: list[bytes] = [b"%PDF-1.4\n"]
    offsets: list[int] = [0]
    for obj_id, body in enumerate(objects, start=1):
        offsets.append(sum(len(p) for p in pdf_parts))
        chunk = f"{obj_id} 0 obj\n{body}\nendobj\n".encode("latin-1", errors="replace")
        pdf_parts.append(chunk)

    xref_offset = sum(len(p) for p in pdf_parts)
    xref_lines = [f"xref\n0 {len(objects) + 1}\n", "0000000000 65535 f \n"]
    for off in offsets[1:]:
        xref_lines.append(f"{off:010d} 00000 n \n")

    trailer = (
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
        f"startxref\n{xref_offset}\n%%EOF\n"
    )
    pdf_parts.append("".join(xref_lines).encode("latin-1"))
    pdf_parts.append(trailer.encode("latin-1"))
    return b"".join(pdf_parts)


def export_report_to_file(
    db_path: str = DEFAULT_DB_PATH,
    config_path: str = "config/settings.yaml",
    output_dir: str = "reports",
) -> Path:
    """Genera el informe Markdown y lo guarda en disco devolviendo su Path."""
    cfg = load_soc_settings(config_path) if Path(config_path).is_file() else {}
    site_id = str(cfg.get("tenant", {}).get("site_id", "Cliente-Auditado-01")).replace(" ", "_")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    out_folder = Path(output_dir)
    out_folder.mkdir(parents=True, exist_ok=True)
    out_file = out_folder / f"incident_report_{site_id}_{stamp}.md"

    markdown_body = build_ens_markdown_report(db_path=db_path, config_path=config_path)
    out_file.write_text(markdown_body, encoding="utf-8")
    return out_file


def export_report_to_pdf(
    db_path: str = DEFAULT_DB_PATH,
    config_path: str = "config/settings.yaml",
    output_dir: str = "reports",
) -> Path:
    """Genera el informe ejecutivo en formato PDF y lo guarda en disco."""
    cfg = load_soc_settings(config_path) if Path(config_path).is_file() else {}
    site_id = str(cfg.get("tenant", {}).get("site_id", "Cliente-Auditado-01")).replace(" ", "_")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    out_folder = Path(output_dir)
    out_folder.mkdir(parents=True, exist_ok=True)
    out_file = out_folder / f"incident_report_{site_id}_{stamp}.pdf"

    pdf_bytes = build_ens_pdf_bytes(db_path=db_path, config_path=config_path)
    out_file.write_bytes(pdf_bytes)
    return out_file


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Exporta informe ejecutivo de auditoría SOC (ENS).")
    parser.add_argument("--output-dir", default="reports", help="Carpeta de salida del informe")
    parser.add_argument(
        "--format",
        choices=("md", "pdf", "both"),
        default="both",
        help="Formato de exportación: md, pdf o both",
    )
    args = parser.parse_args()

    cfg = load_soc_settings("config/settings.yaml") if Path("config/settings.yaml").is_file() else {}
    db = cfg.get("database", {}).get("db_path", DEFAULT_DB_PATH)

    if args.format in ("md", "both"):
        md_path = export_report_to_file(db_path=db, output_dir=args.output_dir)
        print(f"[OK] Informe Markdown generado en '{md_path}' ({md_path.stat().st_size} bytes)")
    if args.format in ("pdf", "both"):
        pdf_path = export_report_to_pdf(db_path=db, output_dir=args.output_dir)
        print(f"[OK] Informe PDF generado en '{pdf_path}' ({pdf_path.stat().st_size} bytes)")

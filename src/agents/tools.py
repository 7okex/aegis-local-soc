"""Herramientas tipadas de PydanticAI para investigación SOC y propuestas Human-in-the-Loop."""

from __future__ import annotations

from src.agents.mitigation_architect import (
    format_playbook_for_soar as _fmt_pb,
    generate_adaptive_defense_playbook as _gen_pb,
)

import ipaddress
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic_ai import RunContext

from src.agents.llm_provider import SOCDependencies
from src.db.database import get_connection, insert_audit_log, insert_proposed_action
from src.db.models import ActionProposal

_VALID_ACTION_TYPES = frozenset({"BLOCK_IP", "RATE_LIMIT", "MONITOR_ONLY"})
_SEVERITY_LEVELS: dict[str, tuple[str, ...]] = {
    "LOW": ("LOW", "MEDIUM", "HIGH", "CRITICAL"),
    "MEDIUM": ("MEDIUM", "HIGH", "CRITICAL"),
    "HIGH": ("HIGH", "CRITICAL"),
    "CRITICAL": ("CRITICAL",),
}


def _load_known_devices(known_devices_path: str | Path) -> dict[str, dict[str, Any]]:
    """Lee el inventario local JSON de forma segura."""
    path = Path(known_devices_path)
    if not path.is_file():
        return {}
    try:
        with path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError):
        return {}

    if not isinstance(data, dict):
        return {}
    return {str(k).strip(): v for k, v in data.items() if isinstance(v, dict)}


def _normalize_ip(ip: str) -> str:
    """Valida y normaliza una dirección IPv4/IPv6 para prevenir inyecciones en comandos."""
    return str(ipaddress.ip_address(ip.strip()))


def _is_protected_target(ip: str, deps: SOCDependencies) -> tuple[bool, str]:
    """Comprueba si una IP pertenece a whitelist_ips, infraestructura crítica o trusted=true."""
    ip_obj = ipaddress.ip_address(ip)
    if ip_obj.is_loopback or ip == "192.168.1.1" or ip in deps.whitelist_ips:
        return True, f"La IP '{ip}' pertenece a whitelist_ips o infraestructura crítica protegida."

    devices = _load_known_devices(deps.known_devices_path)
    device = devices.get(ip)
    if device is not None and bool(device.get("trusted", False)):
        hostname = device.get("hostname") or "desconocido"
        return True, (
            f"La IP '{ip}' ({hostname}) está marcada como 'trusted: true' "
            f"en '{deps.known_devices_path}'."
        )

    return False, ""


def _build_command_preview(action_type: str, target_ip: str) -> str:
    """Genera la vista previa del comando ufw sin ejecutar nada en el sistema."""
    if action_type == "BLOCK_IP":
        return _fmt_pb(_gen_pb(src_ip=target_ip, use_llm=False))[0]
    if action_type == "RATE_LIMIT":
        return _fmt_pb(_gen_pb(src_ip=target_ip, use_llm=False))[0]
    return f"# MONITOR_ONLY: observar tráfico de {target_ip} sin modificar firewall"


def lookup_local_device(ctx: RunContext[SOCDependencies], ip: str) -> dict[str, Any]:
    """Consulta config/known_devices.json y whitelist_ips para identificar una IP en la LAN."""
    try:
        normalized_ip = _normalize_ip(ip)
    except ValueError:
        return {
            "ip": ip,
            "valid_ip": False,
            "known": False,
            "trusted": False,
            "whitelisted": False,
            "error": f"Dirección IP inválida: '{ip}'",
        }

    devices = _load_known_devices(ctx.deps.known_devices_path)
    whitelisted = normalized_ip in ctx.deps.whitelist_ips
    entry = devices.get(normalized_ip)
    if entry is None:
        return {
            "ip": normalized_ip,
            "valid_ip": True,
            "known": False,
            "hostname": None,
            "mac": None,
            "role": "Dispositivo desconocido no registrado en inventario local",
            "trusted": False,
            "whitelisted": whitelisted,
        }

    return {
        "ip": normalized_ip,
        "valid_ip": True,
        "known": bool(entry.get("known", True)),
        "hostname": entry.get("hostname"),
        "mac": entry.get("mac"),
        "role": entry.get("role", "Sin rol especificado"),
        "trusted": bool(entry.get("trusted", False)),
        "whitelisted": whitelisted,
    }


def get_recent_alerts(
    ctx: RunContext[SOCDependencies],
    limit: int = 10,
    min_severity: str = "LOW",
) -> list[dict[str, Any]]:
    """Consulta de solo lectura (SQL parametrizado) de las alertas recientes en SQLite."""
    safe_limit = max(1, min(int(limit), 100))
    sev_key = min_severity.strip().upper()
    allowed_severities = _SEVERITY_LEVELS.get(sev_key, _SEVERITY_LEVELS["LOW"])

    placeholders = ", ".join("?" for _ in allowed_severities)
    if sev_key == "LOW" or sev_key not in _SEVERITY_LEVELS:
        where_clause = f"WHERE severity IS NULL OR severity IN ({placeholders})"
    else:
        where_clause = f"WHERE severity IN ({placeholders})"

    sql = f"""
        SELECT id, timestamp, src_ip, dst_ip_sample, anomaly_score,
               features_json, status, severity, mitre_technique, agent_summary
        FROM alerts
        {where_clause}
        ORDER BY id DESC
        LIMIT ?
    """
    params: tuple[Any, ...] = (*allowed_severities, safe_limit)

    with get_connection(ctx.deps.db_path) as conn:
        rows = conn.execute(sql, params).fetchall()

    results: list[dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        raw_features = item.pop("features_json", "{}")
        try:
            item["features"] = json.loads(raw_features)
        except (TypeError, json.JSONDecodeError):
            item["features"] = {}
        results.append(item)
    return results


def get_ip_history(ctx: RunContext[SOCDependencies], ip: str) -> dict[str, Any]:
    """Agrega el historial previo de alertas y propuestas de acción de una IP en SQLite."""
    try:
        normalized_ip = _normalize_ip(ip)
    except ValueError:
        return {"ip": ip, "valid_ip": False, "error": f"Dirección IP inválida: '{ip}'"}

    with get_connection(ctx.deps.db_path) as conn:
        alert_rows = conn.execute(
            """
            SELECT id, timestamp, src_ip, dst_ip_sample, anomaly_score,
                   status, severity, mitre_technique, agent_summary
            FROM alerts
            WHERE src_ip = ?
            ORDER BY id DESC
            """,
            (normalized_ip,),
        ).fetchall()

        action_rows = conn.execute(
            """
            SELECT id, alert_id, created_at, action_type, target_ip,
                   command_preview, rationale, approval_status, executed_at
            FROM proposed_actions
            WHERE target_ip = ?
            ORDER BY id DESC
            """,
            (normalized_ip,),
        ).fetchall()

    alerts = [dict(r) for r in alert_rows]
    actions = [dict(r) for r in action_rows]

    status_counts: dict[str, int] = {}
    severity_counts: dict[str, int] = {}
    techniques: list[str] = []
    for alert in alerts:
        st = str(alert.get("status") or "UNKNOWN")
        status_counts[st] = status_counts.get(st, 0) + 1
        sev = str(alert.get("severity") or "UNASSIGNED")
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
        tech = alert.get("mitre_technique")
        if tech and tech not in techniques:
            techniques.append(str(tech))

    timestamps = [str(a["timestamp"]) for a in alerts if a.get("timestamp")]
    return {
        "ip": normalized_ip,
        "valid_ip": True,
        "total_alerts": len(alerts),
        "first_seen": min(timestamps) if timestamps else None,
        "last_seen": max(timestamps) if timestamps else None,
        "status_counts": status_counts,
        "severity_counts": severity_counts,
        "mitre_techniques": techniques,
        "recent_alerts": alerts[:5],
        "proposed_actions_count": len(actions),
        "recent_proposed_actions": actions[:5],
    }


def record_pending_proposal(
    deps: SOCDependencies,
    alert_id: int,
    target_ip: str,
    reason: str,
    action_type: str = "BLOCK_IP",
) -> str:
    """Valida protecciones críticas y registra una propuesta PENDING en proposed_actions."""
    normalized_action = action_type.strip().upper()
    if normalized_action == "WHITELIST":
        return (
            "SIN PROPUESTA DE CONTENCIÓN: action_type='WHITELIST' no genera regla de firewall "
            "ni entrada en proposed_actions."
        )
    if normalized_action not in _VALID_ACTION_TYPES:
        return (
            f"ERROR DE VALIDACIÓN: action_type '{action_type}' no soportado. "
            f"Valores permitidos: {sorted(_VALID_ACTION_TYPES)}."
        )

    try:
        normalized_ip = _normalize_ip(target_ip)
    except ValueError:
        return f"ERROR DE VALIDACIÓN: target_ip '{target_ip}' no es una dirección IP válida."

    protected, protection_reason = _is_protected_target(normalized_ip, deps)
    if protected:
        if deps.audit_enabled:
            insert_audit_log(
                actor="triage_agent",
                event_type="WHITELIST_BLOCKED",
                target_ip=normalized_ip,
                details=f"alert_id={alert_id} action_type={normalized_action}: {protection_reason}",
                db_path=deps.db_path,
            )
        return f"RECHAZADO POR POLÍTICA DE SEGURIDAD: {protection_reason} No se registró propuesta."

    clean_reason = reason.strip()
    if not clean_reason:
        return "ERROR DE VALIDACIÓN: 'reason' no puede estar vacío."

    with get_connection(deps.db_path) as conn:
        alert_exists = conn.execute(
            "SELECT id FROM alerts WHERE id = ?",
            (int(alert_id),),
        ).fetchone()
        if alert_exists is None:
            return f"ERROR: La alerta alert_id={alert_id} no existe en la base de datos."

        existing = conn.execute(
            """
            SELECT id, action_type, command_preview
            FROM proposed_actions
            WHERE alert_id = ? AND target_ip = ? AND approval_status = 'PENDING'
            ORDER BY id DESC
            LIMIT 1
            """,
            (int(alert_id), normalized_ip),
        ).fetchone()
        if existing is not None:
            return (
                f"YA EXISTE PROPUESTA PENDING: proposal_id={existing['id']} "
                f"(action_type={existing['action_type']}, command_preview='{existing['command_preview']}')."
            )

    command_preview = _build_command_preview(normalized_action, normalized_ip)
    created_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    proposal = ActionProposal(
        alert_id=int(alert_id),
        created_at=created_at,
        action_type=normalized_action,  # type: ignore[arg-type]
        target_ip=normalized_ip,
        command_preview=command_preview,
        rationale=clean_reason,
        approval_status="PENDING",
    )
    proposal_id = insert_proposed_action(proposal, db_path=deps.db_path)
    if deps.audit_enabled:
        insert_audit_log(
            actor="triage_agent",
            event_type="PROPOSAL_CREATED",
            target_ip=normalized_ip,
            details=(
                f"proposal_id={proposal_id}, alert_id={alert_id}, "
                f"action_type={normalized_action}, command_preview='{command_preview}'"
            ),
            db_path=deps.db_path,
        )
    return (
        f"PROPUESTA REGISTRADA (approval_status='PENDING', NO EJECUTADA): "
        f"proposal_id={proposal_id}, alert_id={alert_id}, action_type={normalized_action}, "
        f"target_ip={normalized_ip}, command_preview='{command_preview}'."
    )


def propose_containment(
    ctx: RunContext[SOCDependencies],
    alert_id: int,
    target_ip: str,
    reason: str,
    action_type: str = "BLOCK_IP",
) -> str:
    """Valida protecciones críticas y registra una propuesta PENDING en proposed_actions."""
    return record_pending_proposal(
        deps=ctx.deps,
        alert_id=alert_id,
        target_ip=target_ip,
        reason=reason,
        action_type=action_type,
    )

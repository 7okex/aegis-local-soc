"""Gestor de ejecución controlada de firewall (estrictamente SIMULATED por defecto)."""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from src.db.database import get_connection, insert_audit_log, update_action_approval

DEFAULT_CONFIG_PATH = "config/settings.yaml"
DEFAULT_WHITELIST_IPS: tuple[str, ...] = ("127.0.0.1", "192.168.1.1", "8.8.8.8", "1.1.1.1")
_ALLOWED_MODES = frozenset({"SIMULATED"})
_VALID_ACTION_TYPES = frozenset({"BLOCK_IP", "RATE_LIMIT", "MONITOR_ONLY"})


@dataclass(frozen=True, slots=True)
class EnforcementResult:
    """Resultado estructurado de aprobar o descartar una propuesta de contención."""

    action_id: int
    success: bool
    mode: str
    approval_status: str
    target_ip: str
    command_preview: str
    message: str


def _load_settings(config_path: str | Path = DEFAULT_CONFIG_PATH) -> dict[str, Any]:
    """Carga la configuración YAML del proyecto."""
    path = Path(config_path)
    if not path.is_file():
        raise FileNotFoundError(f"Archivo de configuración no encontrado: '{path}'")
    with path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"El archivo '{path}' no contiene un diccionario YAML válido.")
    return data


def _load_known_devices(known_devices_path: str | Path) -> dict[str, dict[str, Any]]:
    """Carga el inventario local JSON de forma segura."""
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


def normalize_ip(ip: str) -> str:
    """Valida y normaliza una dirección IPv4/IPv6 con `ipaddress`."""
    return str(ipaddress.ip_address(ip.strip()))


def build_safe_command_preview(action_type: str, target_ip: str, backend: str = "ufw") -> str:
    """Construye la vista previa del comando de firewall para una IP validada."""
    normalized_action = action_type.strip().upper()
    normalized_ip = normalize_ip(target_ip)
    if normalized_action == "BLOCK_IP":
        if backend == "nftables":
            return f"sudo nft add rule inet filter input ip saddr {normalized_ip} drop"
        return f"sudo ufw deny from {normalized_ip} to any"
    if normalized_action == "RATE_LIMIT":
        if backend == "nftables":
            return (
                f"sudo nft add rule inet filter input ip saddr {normalized_ip} "
                f"limit rate 10/minute accept"
            )
        return f"sudo ufw limit from {normalized_ip} to any"
    if normalized_action == "MONITOR_ONLY":
        return f"# MONITOR_ONLY: observar tráfico de {normalized_ip} sin modificar firewall"
    raise ValueError(f"Tipo de acción no soportado: '{action_type}'")


class FirewallEnforcer:
    """Aplica o descarta propuestas aprobadas por un operador humano sin comandos reales de SO."""

    def __init__(self, config_path: str | Path = DEFAULT_CONFIG_PATH) -> None:
        settings = _load_settings(config_path)
        net_cfg = settings.get("network", {})
        db_cfg = settings.get("database", {})
        enf_cfg = settings.get("enforcement", {})
        comp_cfg = settings.get("compliance", {})

        self.db_path: str = str(db_cfg.get("db_path", "data/soc.db"))
        self.known_devices_path: str = str(
            db_cfg.get("known_devices_path", "config/known_devices.json")
        )
        raw_whitelist = net_cfg.get("whitelist_ips", list(DEFAULT_WHITELIST_IPS))
        self.whitelist_ips: tuple[str, ...] = tuple(
            str(ip).strip() for ip in raw_whitelist if str(ip).strip()
        ) or DEFAULT_WHITELIST_IPS

        configured_mode = str(enf_cfg.get("mode", "SIMULATED")).strip().upper()
        self.mode: str = configured_mode if configured_mode in _ALLOWED_MODES else "SIMULATED"
        self.firewall_backend: str = str(enf_cfg.get("firewall_backend", "ufw")).strip().lower()
        self.audit_enabled: bool = bool(comp_cfg.get("audit_enabled", True))
        self.retention_days: int = int(comp_cfg.get("retention_days", 30))

    def _record_audit(
        self,
        actor: str,
        event_type: str,
        details: str,
        target_ip: str | None = None,
    ) -> None:
        """Registra un evento en `audit_log` si la auditoría está habilitada."""
        if not self.audit_enabled:
            return
        insert_audit_log(
            actor=actor,
            event_type=event_type,
            target_ip=target_ip,
            details=details,
            db_path=self.db_path,
        )

    def validate_target_ip(self, target_ip: str) -> tuple[bool, str, str]:
        """Valida formato IP y comprueba que no esté protegida en whitelist_ips ni trusted=true."""
        try:
            normalized_ip = normalize_ip(target_ip)
        except ValueError:
            return False, target_ip, f"Formato de IP inválido: '{target_ip}'."

        ip_obj = ipaddress.ip_address(normalized_ip)
        if ip_obj.is_loopback or normalized_ip == "192.168.1.1" or normalized_ip in self.whitelist_ips:
            return (
                False,
                normalized_ip,
                f"IP '{normalized_ip}' protegida por whitelist_ips o infraestructura crítica.",
            )

        devices = _load_known_devices(self.known_devices_path)
        device = devices.get(normalized_ip)
        if device is not None and bool(device.get("trusted", False)):
            hostname = device.get("hostname") or "desconocido"
            return (
                False,
                normalized_ip,
                f"IP '{normalized_ip}' ({hostname}) marcada como 'trusted: true' en inventario local.",
            )

        return True, normalized_ip, ""

    def _fetch_proposal(self, action_id: int) -> dict[str, Any] | None:
        """Obtiene una fila de `proposed_actions` mediante consulta SQL parametrizada."""
        with get_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT * FROM proposed_actions WHERE id = ?",
                (int(action_id),),
            ).fetchone()
        return dict(row) if row is not None else None

    def approve_and_execute(self, action_id: int) -> EnforcementResult:
        """Aprueba y registra ejecución simulada (`EXECUTED`) sin ejecutar comandos reales de SO."""
        proposal = self._fetch_proposal(action_id)
        if proposal is None:
            return EnforcementResult(
                action_id=int(action_id),
                success=False,
                mode=self.mode,
                approval_status="NOT_FOUND",
                target_ip="",
                command_preview="",
                message=f"No existe propuesta con id={action_id}.",
            )

        current_status = str(proposal.get("approval_status") or "")
        target_ip = str(proposal.get("target_ip") or "")
        action_type = str(proposal.get("action_type") or "")
        stored_preview = str(proposal.get("command_preview") or "")

        if current_status != "PENDING":
            return EnforcementResult(
                action_id=int(action_id),
                success=False,
                mode=self.mode,
                approval_status=current_status,
                target_ip=target_ip,
                command_preview=stored_preview,
                message=f"La propuesta id={action_id} ya fue procesada (estado={current_status}).",
            )

        if action_type.strip().upper() not in _VALID_ACTION_TYPES:
            return EnforcementResult(
                action_id=int(action_id),
                success=False,
                mode=self.mode,
                approval_status=current_status,
                target_ip=target_ip,
                command_preview=stored_preview,
                message=f"Tipo de acción inválido en propuesta id={action_id}: '{action_type}'.",
            )

        allowed, normalized_ip, reason = self.validate_target_ip(target_ip)
        if not allowed:
            self._record_audit(
                actor="firewall_enforcer",
                event_type="POLICY_BLOCKED_WHITELIST",
                target_ip=normalized_ip,
                details=f"action_id={action_id} bloqueada: {reason}",
            )
            return EnforcementResult(
                action_id=int(action_id),
                success=False,
                mode=self.mode,
                approval_status=current_status,
                target_ip=normalized_ip,
                command_preview=stored_preview,
                message=f"Ejecución bloqueada por política de seguridad: {reason}",
            )

        safe_preview = build_safe_command_preview(
            action_type=action_type,
            target_ip=normalized_ip,
            backend=self.firewall_backend,
        )

        # Operación estrictamente simulada: nunca invoca subprocess ni comandos reales de SO.
        update_action_approval(
            action_id=int(action_id),
            approval_status="EXECUTED",
            db_path=self.db_path,
        )
        self._record_audit(
            actor="human_operator",
            event_type="ACTION_APPROVED_SIMULATED",
            target_ip=normalized_ip,
            details=(
                f"action_id={action_id}, action_type={action_type}, "
                f"mode={self.mode}, command_preview='{safe_preview}'"
            ),
        )
        return EnforcementResult(
            action_id=int(action_id),
            success=True,
            mode=self.mode,
            approval_status="EXECUTED",
            target_ip=normalized_ip,
            command_preview=safe_preview,
            message=(
                f"[SIMULATED] Acción #{action_id} ({action_type}) marcada como EXECUTED "
                f"para {normalized_ip}: `{safe_preview}`"
            ),
        )

    def reject_action(self, action_id: int) -> EnforcementResult:
        """Descarta una propuesta PENDING actualizando su estado a REJECTED en SQLite."""
        proposal = self._fetch_proposal(action_id)
        if proposal is None:
            return EnforcementResult(
                action_id=int(action_id),
                success=False,
                mode=self.mode,
                approval_status="NOT_FOUND",
                target_ip="",
                command_preview="",
                message=f"No existe propuesta con id={action_id}.",
            )

        current_status = str(proposal.get("approval_status") or "")
        target_ip = str(proposal.get("target_ip") or "")
        command_preview = str(proposal.get("command_preview") or "")

        if current_status != "PENDING":
            return EnforcementResult(
                action_id=int(action_id),
                success=False,
                mode=self.mode,
                approval_status=current_status,
                target_ip=target_ip,
                command_preview=command_preview,
                message=f"La propuesta id={action_id} ya fue procesada (estado={current_status}).",
            )

        update_action_approval(
            action_id=int(action_id),
            approval_status="REJECTED",
            db_path=self.db_path,
        )
        self._record_audit(
            actor="human_operator",
            event_type="ACTION_REJECTED",
            target_ip=target_ip,
            details=f"action_id={action_id}, command_preview='{command_preview}'",
        )
        return EnforcementResult(
            action_id=int(action_id),
            success=True,
            mode=self.mode,
            approval_status="REJECTED",
            target_ip=target_ip,
            command_preview=command_preview,
            message=f"Propuesta #{action_id} para {target_ip} descartada (REJECTED).",
        )

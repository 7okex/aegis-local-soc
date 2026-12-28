"""Esquemas Pydantic v2 para flujos de red, alertas, propuestas de acción y reportes de triaje."""

from __future__ import annotations

import json
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class FlowWindow(BaseModel):
    """Vector agregado de 8 características por ventana deslizante de 10s y src_ip."""

    model_config = ConfigDict(extra="forbid")

    window_start: str = Field(..., description="Inicio de ventana ISO-8601 UTC")
    window_end: str = Field(..., description="Fin de ventana ISO-8601 UTC")
    src_ip: str = Field(..., description="Dirección IP origen observada")
    dst_ip_sample: Optional[str] = Field(
        default=None, description="IP destino principal o muestra representativa"
    )
    packet_count: int = Field(..., ge=0, description="Total de paquetes emitidos en la ventana")
    byte_count: int = Field(..., ge=0, description="Suma total de bytes transmitidos")
    unique_dst_ips: int = Field(..., ge=0, description="Número de IPs destino distintas")
    unique_dst_ports: int = Field(..., ge=0, description="Número de puertos destino distintos")
    syn_ack_ratio: float = Field(
        ..., ge=0.0, description="Relación (paquetes TCP SYN) / (paquetes TCP ACK + 1)"
    )
    avg_packet_size: float = Field(..., ge=0.0, description="Tamaño medio de paquete en bytes")
    dns_query_count: int = Field(..., ge=0, description="Cantidad de peticiones DNS (puerto 53)")
    max_dns_entropy: float = Field(
        ..., ge=0.0, description="Entropía de Shannon máxima de subdominios consultados"
    )

    high_entropy_dns_count: Optional[int] = Field(
        default=None,
        ge=0,
        exclude=True,
        description="Subdominios unicos con entropia >= 3.6 (excluido del vector ML)",
    )

    def to_feature_dict(self) -> dict[str, int | float]:
        """Devuelve el diccionario ordenado con las 8 features numéricas del modelo ML."""
        return {
            "packet_count": self.packet_count,
            "byte_count": self.byte_count,
            "unique_dst_ips": self.unique_dst_ips,
            "unique_dst_ports": self.unique_dst_ports,
            "syn_ack_ratio": self.syn_ack_ratio,
            "avg_packet_size": self.avg_packet_size,
            "dns_query_count": self.dns_query_count,
            "max_dns_entropy": self.max_dns_entropy,
        }

    def to_feature_vector(self) -> list[float]:
        """Devuelve el vector numérico ordenado para inferencia en IsolationForest."""
        return [float(v) for v in self.to_feature_dict().values()]


class AlertRecord(BaseModel):
    """Registro persistido en la tabla SQLite `alerts`."""

    model_config = ConfigDict(extra="forbid")

    id: Optional[int] = None
    timestamp: str = Field(..., description="Marca temporal ISO-8601 UTC")
    src_ip: str = Field(..., description="IP origen anómala")
    dst_ip_sample: Optional[str] = Field(default=None, description="IP destino muestra")
    anomaly_score: float = Field(..., description="Score de IsolationForest (negativo = anómalo)")
    features_json: str = Field(..., description="JSON serializado con las 8 features")
    status: Literal["NEW", "TRIAGED", "RESOLVED", "FALSE_POSITIVE"] = Field(default="NEW")
    severity: Optional[Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]] = Field(default=None)
    mitre_technique: Optional[str] = Field(default=None)
    agent_summary: Optional[str] = Field(default=None)

    @classmethod
    def from_flow_window(cls, flow: FlowWindow, anomaly_score: float) -> AlertRecord:
        """Construye un AlertRecord en estado NEW a partir de una ventana anómala."""
        return cls(
            timestamp=flow.window_end,
            src_ip=flow.src_ip,
            dst_ip_sample=flow.dst_ip_sample,
            anomaly_score=round(anomaly_score, 6),
            features_json=json.dumps(flow.to_feature_dict(), ensure_ascii=False),
            status="NEW",
        )


class ActionProposal(BaseModel):
    """Propuesta de contención en cola Human-in-the-Loop (`proposed_actions`)."""

    model_config = ConfigDict(extra="forbid")

    id: Optional[int] = None
    alert_id: int = Field(..., ge=1)
    created_at: str = Field(..., description="Timestamp ISO-8601 UTC de creación")
    action_type: Literal["BLOCK_IP", "RATE_LIMIT", "MONITOR_ONLY"]
    target_ip: str = Field(..., description="IP objetivo de la mitigación")
    command_preview: str = Field(
        ..., description="Comando de firewall propuesto (ej. sudo ufw deny from ...)"
    )
    rationale: str = Field(..., description="Justificación técnica para el operador humano")
    approval_status: Literal["PENDING", "APPROVED", "REJECTED", "EXECUTED"] = Field(
        default="PENDING"
    )
    executed_at: Optional[str] = Field(default=None)


class TriageReport(BaseModel):
    """Veredicto estructurado emitido por el Agente de Triaje tras analizar una alerta."""

    model_config = ConfigDict(extra="forbid")

    alert_id: Optional[int] = None
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    mitre_technique: str = Field(..., description="Código y nombre MITRE ATT&CK aplicable")
    summary: str = Field(..., description="Explicación técnica concisa del comportamiento")
    recommended_action: Literal["BLOCK_IP", "RATE_LIMIT", "MONITOR_ONLY", "WHITELIST"]
    rationale: str = Field(..., description="Motivo de la recomendación para revisión humana")

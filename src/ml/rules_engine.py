"""Motor de reglas deterministas mapeadas a MITRE ATT&CK para detección híbrida."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Literal

from src.db.models import FlowWindow


@dataclass(frozen=True)
class RuleMatch:
    """Firma determinista disparada sobre una ventana FlowWindow."""

    rule_id: str
    mitre_technique: str
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    description: str
    score_penalty: float

    def to_dict(self) -> dict[str, str | float]:
        return asdict(self)


def evaluate_rules(flow: FlowWindow) -> list[RuleMatch]:
    """Evalúa 5 reglas deterministas sobre una ventana agregada de 10 segundos."""
    matches: list[RuleMatch] = []

    # RULE-001: Escaneo de puertos TCP SYN Stealth (T1046)
    if flow.unique_dst_ports >= 15 and flow.syn_ack_ratio >= 3.0:
        matches.append(
            RuleMatch(
                rule_id="RULE-001",
                mitre_technique="T1046 - Network Service Discovery",
                severity="HIGH",
                description=(
                    f"Escaneo SYN detectado: {flow.unique_dst_ports} puertos destino "
                    f"con ratio SYN/ACK={flow.syn_ack_ratio:.2f}."
                ),
                score_penalty=-0.18,
            )
        )

    # RULE-002: Fuerza bruta / ráfaga de autenticación de bajo volumen (T1110)
    if (
        25 <= flow.packet_count < 300
        and flow.unique_dst_ports <= 3
        and flow.dns_query_count == 0
        and flow.byte_count < 500_000
        and flow.syn_ack_ratio >= 0.25
        and flow.avg_packet_size <= 300.0
    ):
        matches.append(
            RuleMatch(
                rule_id="RULE-002",
                mitre_technique="T1110 - Brute Force",
                severity="HIGH",
                description=(
                    f"Ráfaga concentrada de {flow.packet_count} paquetes hacia "
                    f"{flow.unique_dst_ports} puerto(s) destino."
                ),
                score_penalty=-0.14,
            )
        )

    # RULE-003: DNS Tunneling o dominios DGA por entropía de Shannon (T1071.004)
    high_ent_count = getattr(flow, "high_entropy_dns_count", None)
    dns_volume_ok = (
        high_ent_count >= 5 if high_ent_count is not None else flow.dns_query_count >= 5
    )
    if flow.max_dns_entropy >= 3.6 and dns_volume_ok:
        detail = (
            f"{high_ent_count} subdominios únicos de alta entropía "
            f"({flow.dns_query_count} consultas DNS)"
            if high_ent_count is not None
            else f"{flow.dns_query_count} consultas DNS"
        )
        matches.append(
            RuleMatch(
                rule_id="RULE-003",
                mitre_technique="T1071.004 - Application Layer Protocol: DNS",
                severity="CRITICAL",
                description=(
                    f"Posible DGA/DNS Tunneling: entropía máxima={flow.max_dns_entropy:.2f} "
                    f"en {detail}."
                ),
                score_penalty=-0.20,
            )
        )

    # RULE-004: Exfiltración de datos por volumen saliente elevado (T1048)
    if (
        flow.byte_count >= 500_000
        and flow.avg_packet_size >= 900.0
        and flow.unique_dst_ips <= 2
        and flow.unique_dst_ports <= 2
        and flow.dns_query_count == 0
    ):
        matches.append(
            RuleMatch(
                rule_id="RULE-004",
                mitre_technique="T1048 - Exfiltration Over Alternative Protocol",
                severity="CRITICAL",
                description=(
                    f"Transferencia saliente anómala: {flow.byte_count:,} bytes "
                    f"(tamaño medio={flow.avg_packet_size:.1f} B)."
                ),
                score_penalty=-0.19,
            )
        )

    # RULE-005: Inundación de paquetes / Denegación de Servicio (T1498)
    # 1) Descarga ACK concentrada (1-2 IPs): mantiene techo estricto < 1500 pkts y < 50 DNS
    is_download_ack_stream = (
        flow.packet_count < 1500
        and flow.syn_ack_ratio < 0.25
        and flow.dns_query_count < 50
        and flow.avg_packet_size <= 150.0
        and flow.unique_dst_ports <= 5
    )
    # 2) Navegación multi-destino (CDNs/HTTPS/QUIC): tolera ráfagas pesadas si hay
    #    dispersión real (>= 5 IPs), baja tasa SYN/ACK y DNS proporcional (<= 25% pkts)
    is_multi_cdn_browsing = (
        flow.syn_ack_ratio < 0.25
        and flow.avg_packet_size < 900.0
        and (
            (flow.unique_dst_ips >= 3 and flow.packet_count < 1500 and flow.dns_query_count < 50)
            or (
                flow.unique_dst_ips >= 5
                and flow.packet_count < 3000
                and flow.dns_query_count < 200
                and flow.dns_query_count <= flow.packet_count * 0.25
            )
        )
    )
    if (
        flow.packet_count >= 300
        and flow.avg_packet_size < 900.0
        and not (is_download_ack_stream or is_multi_cdn_browsing)
    ):
        matches.append(
            RuleMatch(
                rule_id="RULE-005",
                mitre_technique="T1498 - Network Denial of Service",
                severity="HIGH",
                description=(
                    f"Inundación de tráfico: {flow.packet_count} paquetes en ventana de 10s."
                ),
                score_penalty=-0.16,
            )
        )

    return matches


def combine_hybrid_score(ml_score: float, matches: list[RuleMatch]) -> float:
    """Combina el score de IsolationForest con la penalización de las reglas activadas."""
    if not matches:
        return ml_score
    worst_penalty = min(m.score_penalty for m in matches)
    return round(min(ml_score, worst_penalty), 6)

"""Extractor de las 8 características numéricas por ventana de 10s y src_ip."""

from __future__ import annotations

import ipaddress
import math
from collections import Counter, defaultdict
from collections.abc import Iterable
from datetime import datetime, timezone

from src.db.models import FlowWindow
from src.sensor.pcap_reader import PacketRecord

FEATURE_NAMES: tuple[str, ...] = (
    "packet_count",
    "byte_count",
    "unique_dst_ips",
    "unique_dst_ports",
    "syn_ack_ratio",
    "avg_packet_size",
    "dns_query_count",
    "max_dns_entropy",
)


def _parse_network(local_subnet: str | None) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    if not local_subnet:
        return None
    try:
        return ipaddress.ip_network(local_subnet.strip(), strict=False)
    except ValueError:
        return None


def is_noise_ip(ip: str, local_subnet: str | None = None) -> bool:
    """Devuelve True si la IP es broadcast, multicast, link-local, no especificada o broadcast de subred."""
    clean_ip = ip.strip().split("%", 1)[0]
    if not clean_ip or clean_ip == "255.255.255.255":
        return True
    try:
        addr = ipaddress.ip_address(clean_ip)
    except ValueError:
        return True
    if addr.is_unspecified or addr.is_multicast or addr.is_link_local:
        return True
    net = _parse_network(local_subnet)
    if (
        net is not None
        and isinstance(addr, ipaddress.IPv4Address)
        and isinstance(net, ipaddress.IPv4Network)
        and net.prefixlen < 31
        and addr == net.broadcast_address
    ):
        return True
    return False


SERVICE_REPLY_PORTS: frozenset[int] = frozenset({53, 80, 123, 443, 853})
HIGH_ENTROPY_DNS_THRESHOLD: float = 3.6


def _is_in_network(
    ip: str,
    net: ipaddress.IPv4Network | ipaddress.IPv6Network | None,
) -> bool:
    if net is None:
        return False
    clean_ip = ip.strip().split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(clean_ip)
    except ValueError:
        return False
    return addr.version == net.version and addr in net


def is_inbound_service_reply(pkt: PacketRecord, local_subnet: str | None = None) -> bool:
    """Devuelve True si el paquete es una respuesta estándar de servidor externo hacia cliente LAN."""
    net = _parse_network(local_subnet)
    if net is None:
        return False
    src_port = getattr(pkt, "src_port", None)
    dst_port = getattr(pkt, "dst_port", None)
    if src_port not in SERVICE_REPLY_PORTS or dst_port is None or dst_port < 1024:
        return False
    # Nunca descartar intentos entrantes de conexión nueva (SYN puro sin ACK)
    if getattr(pkt, "is_tcp_syn", False) and not getattr(pkt, "is_tcp_ack", False):
        return False
    # Nunca descartar consultas DNS entrantes hacia la LAN
    if getattr(pkt, "is_dns_query", False):
        return False
    return not _is_in_network(pkt.src_ip, net) and _is_in_network(pkt.dst_ip, net)


def is_noise_packet(pkt: PacketRecord, local_subnet: str | None = None) -> bool:
    """Devuelve True si origen o destino pertenecen a rangos de ruido de descubrimiento."""
    return is_noise_ip(pkt.src_ip, local_subnet=local_subnet) or is_noise_ip(
        pkt.dst_ip, local_subnet=local_subnet
    )


def compute_shannon_entropy(text: str) -> float:
    """Calcula la entropía de Shannon (en bits/carácter) de una cadena."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    entropy = -sum((count / length) * math.log2(count / length) for count in counts.values())
    return round(entropy, 6)


def compute_subdomain_entropy(domain: str) -> float:
    """Calcula la entropía de Shannon del subdominio izquierdo (domain.split('.')[0])."""
    cleaned = domain.strip().rstrip(".").lower()
    if not cleaned:
        return 0.0
    left_label = cleaned.split(".")[0]
    return compute_shannon_entropy(left_label)


def _format_utc_iso(epoch_seconds: float) -> str:
    """Formatea un timestamp Unix a cadena ISO-8601 UTC."""
    return datetime.fromtimestamp(epoch_seconds, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _build_flow_window(
    src_ip: str,
    window_start_ts: float,
    window_end_ts: float,
    packets: list[PacketRecord],
) -> FlowWindow:
    """Agrega una lista de paquetes de una ventana y src_ip en un FlowWindow."""
    packet_count = len(packets)
    byte_count = sum(pkt.length for pkt in packets)

    dst_ip_counts = Counter(pkt.dst_ip for pkt in packets if pkt.dst_ip)
    dst_ip_sample = dst_ip_counts.most_common(1)[0][0] if dst_ip_counts else None
    unique_dst_ips = len(dst_ip_counts)

    unique_dst_ports = len({pkt.dst_port for pkt in packets if pkt.dst_port is not None})

    syn_count = sum(1 for pkt in packets if pkt.is_tcp_syn)
    ack_count = sum(1 for pkt in packets if pkt.is_tcp_ack)
    syn_ack_ratio = round(syn_count / (ack_count + 1), 6)

    avg_packet_size = round(byte_count / packet_count, 6) if packet_count > 0 else 0.0

    dns_query_count = sum(1 for pkt in packets if pkt.is_dns_query)
    dns_entropies = [
        (
            pkt.dns_qname.strip().rstrip(".").lower().split(".")[0],
            compute_subdomain_entropy(pkt.dns_qname),
        )
        for pkt in packets
        if pkt.dns_qname
    ]
    max_dns_entropy = max((ent for _, ent in dns_entropies), default=0.0)
    high_entropy_dns_count = len(
        {label for label, ent in dns_entropies if label and ent >= HIGH_ENTROPY_DNS_THRESHOLD}
    )

    return FlowWindow(
        window_start=_format_utc_iso(window_start_ts),
        window_end=_format_utc_iso(window_end_ts),
        src_ip=src_ip,
        dst_ip_sample=dst_ip_sample,
        packet_count=packet_count,
        byte_count=byte_count,
        unique_dst_ips=unique_dst_ips,
        unique_dst_ports=unique_dst_ports,
        syn_ack_ratio=syn_ack_ratio,
        avg_packet_size=avg_packet_size,
        dns_query_count=dns_query_count,
        max_dns_entropy=max_dns_entropy,
        high_entropy_dns_count=high_entropy_dns_count,
    )


def extract_flow_windows(
    packets: Iterable[PacketRecord],
    window_seconds: int = 10,
    local_subnet: str | None = None,
) -> list[FlowWindow]:
    """Agrupa paquetes en ventanas de `window_seconds` segundos por `src_ip`."""
    if window_seconds <= 0:
        raise ValueError("window_seconds debe ser un entero positivo.")

    buckets: dict[tuple[float, str], list[PacketRecord]] = defaultdict(list)
    for pkt in packets:
        if is_noise_packet(pkt, local_subnet=local_subnet) or is_inbound_service_reply(
            pkt, local_subnet=local_subnet
        ):
            continue
        bucket_start = float(math.floor(pkt.timestamp / window_seconds) * window_seconds)
        buckets[(bucket_start, pkt.src_ip)].append(pkt)

    windows: list[FlowWindow] = []
    for (bucket_start, src_ip) in sorted(buckets.keys(), key=lambda key: (key[0], key[1])):
        window_packets = buckets[(bucket_start, src_ip)]
        windows.append(
            _build_flow_window(
                src_ip=src_ip,
                window_start_ts=bucket_start,
                window_end_ts=bucket_start + window_seconds,
                packets=window_packets,
            )
        )
    return windows

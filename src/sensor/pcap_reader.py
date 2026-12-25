"""Lector determinista de archivos PCAP/PCAPNG mediante Scapy 2.8.0."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from scapy.all import DNS, IP, TCP, UDP, IPv6, PcapReader


@dataclass(frozen=True, slots=True)
class PacketRecord:
    """Representación normalizada e inmutable de un paquete de red capturado."""

    timestamp: float
    src_ip: str
    dst_ip: str
    length: int
    dst_port: Optional[int] = None
    is_tcp_syn: bool = False
    is_tcp_ack: bool = False
    is_dns_query: bool = False
    dns_qname: Optional[str] = None
    src_port: Optional[int] = None


def _extract_dns_qname(packet: object) -> Optional[str]:
    """Extrae el nombre DNS consultado si la capa DNS contiene una pregunta."""
    if not packet.haslayer(DNS):  # type: ignore[attr-defined]
        return None
    dns_layer = packet[DNS]  # type: ignore[index]
    # Solo consideramos peticiones DNS (qr == 0) cuando exista registro qd.
    if getattr(dns_layer, "qr", 0) != 0 or dns_layer.qd is None:
        return None
    raw_qname = getattr(dns_layer.qd, "qname", None)
    if raw_qname is None:
        return None
    if isinstance(raw_qname, bytes):
        decoded = raw_qname.decode("utf-8", errors="ignore")
    else:
        decoded = str(raw_qname)
    cleaned = decoded.strip().rstrip(".").lower()
    return cleaned or None


def packet_to_record(packet: object) -> Optional[PacketRecord]:
    """Convierte un paquete Scapy en PacketRecord; devuelve None si no tiene capa IP."""
    if packet.haslayer(IP):  # type: ignore[attr-defined]
        ip_layer = packet[IP]  # type: ignore[index]
        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)
    elif packet.haslayer(IPv6):  # type: ignore[attr-defined]
        ip_layer = packet[IPv6]  # type: ignore[index]
        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)
    else:
        return None

    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    is_tcp_syn = False
    is_tcp_ack = False

    if packet.haslayer(TCP):  # type: ignore[attr-defined]
        tcp_layer = packet[TCP]  # type: ignore[index]
        src_port = int(tcp_layer.sport)
        dst_port = int(tcp_layer.dport)
        flags_val = int(tcp_layer.flags)
        is_tcp_syn = bool(flags_val & 0x02)
        is_tcp_ack = bool(flags_val & 0x10)
    elif packet.haslayer(UDP):  # type: ignore[attr-defined]
        udp_layer = packet[UDP]  # type: ignore[index]
        src_port = int(udp_layer.sport)
        dst_port = int(udp_layer.dport)

    dns_qname = _extract_dns_qname(packet)
    is_dns_query = dst_port == 53 or dns_qname is not None

    return PacketRecord(
        timestamp=float(packet.time),  # type: ignore[attr-defined]
        src_ip=src_ip,
        dst_ip=dst_ip,
        length=len(packet),  # type: ignore[arg-type]
        dst_port=dst_port,
        is_tcp_syn=is_tcp_syn,
        is_tcp_ack=is_tcp_ack,
        is_dns_query=is_dns_query,
        dns_qname=dns_qname,
        src_port=src_port,
    )


def read_pcap(pcap_path: str | Path) -> list[PacketRecord]:
    """Lee un archivo .pcap/.pcapng y devuelve los paquetes IP ordenados cronológicamente."""
    path = Path(pcap_path)
    if not path.is_file():
        raise FileNotFoundError(f"Archivo PCAP no encontrado: '{path}'")

    records: list[PacketRecord] = []
    with PcapReader(str(path)) as reader:
        for pkt in reader:
            record = packet_to_record(pkt)
            if record is not None:
                records.append(record)

    records.sort(key=lambda r: r.timestamp)
    return records

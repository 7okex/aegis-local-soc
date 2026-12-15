"""Generación reproducible de tráfico de prueba mixto (benigno + ataques) con Scapy 2.8.0."""

from __future__ import annotations

import random
import string
from pathlib import Path

from scapy.all import DNS, DNSQR, IP, TCP, UDP, Ether, wrpcap

BENIGN_DOMAINS = [
    "www.google.com",
    "api.github.com",
    "updates.ubuntu.com",
    "cdn.jsdelivr.net",
    "docs.python.org",
]


def build_demo_pcap(output_path: str = "data/sample_pcaps/demo_mixed.pcap") -> Path:
    """Genera un archivo .pcap determinista con tráfico normal, escaneo TCP SYN y DNS DGA."""
    rng = random.Random(42)
    out_file = Path(output_path)
    out_file.parent.mkdir(parents=True, exist_ok=True)

    packets = []

    # 1A. Tráfico benigno web (300 paquetes HTTPS desde dispositivos conocidos)
    for i in range(300):
        src = rng.choice(["192.168.1.10", "192.168.1.15"])
        pkt = (
            Ether()
            / IP(src=src, dst="93.184.216.34")
            / TCP(sport=40000 + i, dport=443, flags="PA")
            / (b"X" * 450)
        )
        pkt.time = 1700000000.0 + (i * 0.05)
        packets.append(pkt)

    # 1B. Tráfico benigno DNS (200 consultas legítimas de baja entropía desde hosts conocidos)
    for i in range(200):
        src = rng.choice(["192.168.1.10", "192.168.1.15"])
        qname = rng.choice(BENIGN_DOMAINS)
        pkt = (
            Ether()
            / IP(src=src, dst="8.8.8.8")
            / UDP(sport=45000 + i, dport=53)
            / DNS(rd=1, qd=DNSQR(qname=qname))
        )
        pkt.time = 1700000000.25 + (i * 0.07)
        packets.append(pkt)

    # 2. Ataque simulado A: Escaneo TCP SYN stealth a 120 puertos desde 192.168.1.99
    for idx, port in enumerate(range(20, 140)):
        pkt = (
            Ether()
            / IP(src="192.168.1.99", dst="192.168.1.10")
            / TCP(sport=55000 + idx, dport=port, flags="S")
        )
        pkt.time = 1700000020.0 + (idx * 0.02)  # Ráfaga concentrada de 2.4 segundos
        packets.append(pkt)

    # 3. Ataque simulado B: Exfiltración / DGA DNS de alta entropía desde 192.168.1.77
    alphabet = string.ascii_lowercase + string.digits
    for idx in range(25):
        rand_sub = "".join(rng.choices(alphabet, k=28))
        qname = f"{rand_sub}.c2-beacon-node.xyz"
        pkt = (
            Ether()
            / IP(src="192.168.1.77", dst="8.8.8.8")
            / UDP(sport=51000 + idx, dport=53)
            / DNS(rd=1, qd=DNSQR(qname=qname))
        )
        pkt.time = 1700000035.0 + (idx * 0.1)
        packets.append(pkt)

    # Ordenar cronológicamente para simular captura real continua
    packets.sort(key=lambda p: float(p.time))
    wrpcap(str(out_file), packets)
    return out_file


if __name__ == "__main__":
    generated = build_demo_pcap()
    print(f"[OK] Archivo PCAP generado en '{generated}' ({generated.stat().st_size} bytes)")

"""Pruebas unitarias para extracción de 8 características, entropía DNS, tshark y ML."""

from __future__ import annotations

from pathlib import Path

from scripts.generate_demo_pcap import build_demo_pcap
from src.ml.detector import AnomalyDetector
from src.sensor.feature_extractor import (
    FEATURE_NAMES,
    compute_shannon_entropy,
    compute_subdomain_entropy,
    extract_flow_windows,
)
from src.sensor.live_capture import parse_tshark_line
from src.sensor.pcap_reader import PacketRecord


def test_shannon_entropy_and_subdomain_entropy() -> None:
    """Valida el cálculo de entropía de Shannon sobre dominios benignos y DGA."""
    assert compute_shannon_entropy("") == 0.0
    assert compute_shannon_entropy("aaaaaa") == 0.0
    assert compute_subdomain_entropy("www.google.com") < 2.5

    dga_domain = "x9k2m7q4p8z1w5v3b6n0c2f8h4j.c2-beacon-node.xyz"
    assert compute_subdomain_entropy(dga_domain) > 3.8


def test_extract_flow_windows_eight_features_syn_scan() -> None:
    """Valida las 8 métricas numéricas agregadas en ventanas de 10s por src_ip."""
    base_ts = 1700000020.0
    packets: list[PacketRecord] = []

    for offset in range(40):
        packets.append(
            PacketRecord(
                timestamp=base_ts + (offset * 0.05),
                src_ip="192.168.1.99",
                dst_ip="192.168.1.10" if offset < 30 else "192.168.1.15",
                length=60,
                dst_port=100 + offset,
                is_tcp_syn=True,
                is_tcp_ack=False,
                is_dns_query=False,
            )
        )

    packets.append(
        PacketRecord(
            timestamp=base_ts + 3.0,
            src_ip="192.168.1.99",
            dst_ip="8.8.8.8",
            length=90,
            dst_port=53,
            is_dns_query=True,
            dns_qname="x9k2m7q4p8z1w5v3b6n0c2f8h4j.c2-beacon-node.xyz",
        )
    )

    windows = extract_flow_windows(packets, window_seconds=10)
    assert len(windows) == 1
    win = windows[0]
    feature_dict = win.to_feature_dict()

    assert tuple(feature_dict.keys()) == FEATURE_NAMES
    assert win.packet_count == 41
    assert win.byte_count == (40 * 60) + 90
    assert win.unique_dst_ips == 3
    assert win.unique_dst_ports == 41
    assert win.syn_ack_ratio == 40.0
    assert round(win.avg_packet_size, 2) == round(((40 * 60) + 90) / 41, 2)
    assert win.dns_query_count == 1
    assert win.max_dns_entropy > 3.8


def test_parse_tshark_line_tcp_dns_and_invalid() -> None:
    """Valida el parseo TSV de líneas emitidas por `tshark -T fields`."""
    tcp_line = "1700000020.5\t192.168.1.99\t\t192.168.1.10\t\t64\t80\t\t1\t0\t\t"
    tcp_pkt = parse_tshark_line(tcp_line)
    assert tcp_pkt is not None
    assert tcp_pkt.src_ip == "192.168.1.99"
    assert tcp_pkt.dst_ip == "192.168.1.10"
    assert tcp_pkt.dst_port == 80
    assert tcp_pkt.is_tcp_syn is True
    assert tcp_pkt.is_tcp_ack is False
    assert tcp_pkt.is_dns_query is False

    dns_query_line = "1700000035.1\t192.168.1.77\t\t8.8.8.8\t\t95\t\t53\t0\t0\t0\tabc123xyz987.evil.xyz."
    dns_pkt = parse_tshark_line(dns_query_line)
    assert dns_pkt is not None
    assert dns_pkt.is_dns_query is True
    assert dns_pkt.dns_qname == "abc123xyz987.evil.xyz"

    dns_resp_line = "1700000035.2\t8.8.8.8\t\t192.168.1.77\t\t120\t\t53\t0\t0\t1\tabc123xyz987.evil.xyz."
    resp_pkt = parse_tshark_line(dns_resp_line)
    assert resp_pkt is not None
    assert resp_pkt.is_dns_query is False
    assert resp_pkt.dns_qname is None

    assert parse_tshark_line("\t\t\t\t\t\t\t\t\t\t\t") is None


def test_anomaly_detector_on_demo_mixed_pcap(tmp_path: Path) -> None:
    """Verifica que IsolationForest detecta 192.168.1.99 y 192.168.1.77 en demo_mixed.pcap."""
    demo_pcap = Path("data/sample_pcaps/demo_mixed.pcap")
    if not demo_pcap.is_file():
        demo_pcap = build_demo_pcap(str(tmp_path / "demo_mixed.pcap"))

    detector = AnomalyDetector("config/settings.yaml")
    scored, alerts = detector.analyze_pcap(demo_pcap, persist=False)

    assert len(scored) >= 4
    anomalous_ips = {alert.src_ip for alert in alerts}
    assert "192.168.1.99" in anomalous_ips
    assert "192.168.1.77" in anomalous_ips
    assert "192.168.1.10" not in anomalous_ips
    assert "192.168.1.15" not in anomalous_ips
    assert all(alert.anomaly_score < detector.anomaly_threshold for alert in alerts)

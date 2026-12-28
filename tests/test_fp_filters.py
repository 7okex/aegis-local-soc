"""Pruebas de regresión Fases 2A y 2B: ruido, scaler, src_port, respuestas de servicio y reglas."""

from __future__ import annotations

import math
from types import SimpleNamespace

from src.db.models import FlowWindow
from src.ml.detector import AnomalyDetector
from src.ml.rules_engine import evaluate_rules
from src.sensor.feature_extractor import (
    extract_flow_windows,
    is_inbound_service_reply,
    is_noise_ip,
)
from src.sensor.live_capture import (
    _TSHARK_FIELDS,
    _score_window_ml,
    aggregate_packets_to_windows,
    parse_tshark_line,
    process_packet_batch,
)
from src.sensor.pcap_reader import PacketRecord


def test_is_noise_ip_filters_broadcast_multicast_and_subnet_broadcast() -> None:
    assert is_noise_ip("0.0.0.0") is True
    assert is_noise_ip("255.255.255.255") is True
    assert is_noise_ip("224.0.0.251") is True
    assert is_noise_ip("fe80::1%eth0") is True
    assert is_noise_ip("192.168.0.255", local_subnet="192.168.0.0/24") is True
    assert is_noise_ip("192.168.0.30", local_subnet="192.168.0.0/24") is False
    assert is_noise_ip("142.251.150.2", local_subnet="192.168.0.0/24") is False


def test_aggregate_and_batch_drop_dhcp_multicast_and_directed_broadcast(tmp_path) -> None:
    noise_pkts = [
        {"src_ip": "0.0.0.0", "dst_ip": "255.255.255.255", "length": 342, "dst_port": 67},
        {"src_ip": "192.168.0.30", "dst_ip": "224.0.0.251", "length": 90, "dst_port": 5353},
        {"src_ip": "192.168.0.30", "dst_ip": "192.168.0.255", "length": 78, "dst_port": 137},
    ]
    assert (
        aggregate_packets_to_windows(
            noise_pkts,
            "2026-12-25T03:00:00Z",
            "2026-12-25T03:00:10Z",
            local_subnet="192.168.0.0/24",
        )
        == []
    )
    stats = process_packet_batch(
        noise_pkts,
        db_path=str(tmp_path / "noise.db"),
        local_subnet="192.168.0.0/24",
    )
    assert stats["windows_evaluated"] == 0
    assert stats["alerts_created"] == 0


def test_score_window_ml_matches_anomaly_detector_with_scaler() -> None:
    win = FlowWindow(
        window_start="2026-12-25T03:00:00Z",
        window_end="2026-12-25T03:00:10Z",
        src_ip="192.168.0.30",
        dst_ip_sample="142.251.150.2",
        packet_count=45,
        byte_count=18000,
        unique_dst_ips=2,
        unique_dst_ports=1,
        syn_ack_ratio=0.05,
        avg_packet_size=400.0,
        dns_query_count=1,
        max_dns_entropy=2.4,
    )
    detector = AnomalyDetector("config/settings.yaml")
    expected = detector.score_windows([win])[0][1]
    actual = _score_window_ml(win)
    assert math.isclose(actual, expected, rel_tol=1e-9, abs_tol=1e-9)


def test_rule_002_ignores_https_browsing_and_download_acks() -> None:
    https_browsing = FlowWindow(
        window_start="2026-12-25T03:00:00Z",
        window_end="2026-12-25T03:00:10Z",
        src_ip="192.168.0.30",
        dst_ip_sample="142.251.150.2",
        packet_count=60,
        byte_count=65000,
        unique_dst_ips=1,
        unique_dst_ports=1,
        syn_ack_ratio=0.05,
        avg_packet_size=1083.33,
        dns_query_count=0,
        max_dns_entropy=0.0,
    )
    download_acks = https_browsing.model_copy(
        update={"packet_count": 120, "byte_count": 8000, "syn_ack_ratio": 0.0, "avg_packet_size": 66.67}
    )
    brute_force = https_browsing.model_copy(
        update={"packet_count": 30, "byte_count": 3000, "unique_dst_ports": 2, "syn_ack_ratio": 1.0, "avg_packet_size": 100.0}
    )
    assert not any(r.rule_id == "RULE-002" for r in evaluate_rules(https_browsing))
    assert not any(r.rule_id == "RULE-002" for r in evaluate_rules(download_acks))
    assert any(r.rule_id == "RULE-002" for r in evaluate_rules(brute_force))


def test_parse_tshark_line_extracts_src_port_and_stays_12_field_compatible() -> None:
    assert len(_TSHARK_FIELDS) == 14
    assert _TSHARK_FIELDS[-2:] == ("tcp.srcport", "udp.srcport")

    live_https = "1700000050.1	142.251.150.2		192.168.0.30		1420	52341		0	1			443	"
    pkt = parse_tshark_line(live_https)
    assert pkt is not None
    assert pkt.src_port == 443
    assert pkt.dst_port == 52341
    assert pkt.is_tcp_ack is True

    live_dns_resp = "1700000050.2	8.8.8.8		192.168.0.30		120		53120	0	0	1	example.com.		53"
    dpkt = parse_tshark_line(live_dns_resp)
    assert dpkt is not None
    assert dpkt.src_port == 53
    assert dpkt.dst_port == 53120
    assert dpkt.is_dns_query is False

    legacy_12 = "1700000020.5	192.168.1.99		192.168.1.10		64	80		1	0		"
    lpkt = parse_tshark_line(legacy_12)
    assert lpkt is not None
    assert lpkt.src_port is None
    assert lpkt.dst_port == 80


def test_inbound_service_reply_drops_https_quic_dns_replies_only() -> None:
    subnet = "192.168.0.0/24"
    https_ack = PacketRecord(1.0, "142.251.150.2", "192.168.0.30", 1420, dst_port=52341, is_tcp_ack=True, src_port=443)
    https_synack = PacketRecord(1.1, "104.26.1.19", "192.168.0.30", 66, dst_port=52341, is_tcp_syn=True, is_tcp_ack=True, src_port=443)
    quic_udp = PacketRecord(1.2, "216.239.32.36", "192.168.0.30", 1250, dst_port=51100, src_port=443)
    dns_reply = PacketRecord(1.3, "8.8.8.8", "192.168.0.30", 120, dst_port=53120, is_dns_query=False, src_port=53)

    assert is_inbound_service_reply(https_ack, subnet) is True
    assert is_inbound_service_reply(https_synack, subnet) is True
    assert is_inbound_service_reply(quic_udp, subnet) is True
    assert is_inbound_service_reply(dns_reply, subnet) is True

    # Debe conservar siempre posibles ataques o tráfico no-respuesta
    spoofed_syn = PacketRecord(1.4, "185.220.101.4", "192.168.0.30", 60, dst_port=8080, is_tcp_syn=True, is_tcp_ack=False, src_port=443)
    hit_low_port = PacketRecord(1.5, "185.220.101.4", "192.168.0.30", 60, dst_port=22, is_tcp_ack=True, src_port=443)
    outbound_lan = PacketRecord(1.6, "192.168.0.30", "142.251.150.2", 500, dst_port=443, is_tcp_ack=True, src_port=52341)
    lateral_lan = PacketRecord(1.7, "192.168.0.50", "192.168.0.10", 500, dst_port=55000, is_tcp_ack=True, src_port=443)
    dns_query_in = PacketRecord(1.8, "8.8.8.8", "192.168.0.30", 90, dst_port=53120, is_dns_query=True, src_port=53)

    for kept in (spoofed_syn, hit_low_port, outbound_lan, lateral_lan, dns_query_in):
        assert is_inbound_service_reply(kept, subnet) is False

    # Sin local_subnet nunca se descarta
    assert is_inbound_service_reply(https_ack, None) is False


def test_extract_flow_windows_filters_inbound_cdn_replies_keeps_inbound_syn_scan() -> None:
    pkts = [
        PacketRecord(1700000100.1, "142.251.150.2", "192.168.0.30", 1420, dst_port=52341, is_tcp_ack=True, src_port=443),
        PacketRecord(1700000100.2, "185.220.101.4", "192.168.0.30", 60, dst_port=8080, is_tcp_syn=True, is_tcp_ack=False, src_port=443),
        # Objeto duck-typed sin atributo src_port (como _PacketItem en purple_team_sim)
        SimpleNamespace(
            timestamp=1700000100.3,
            src_ip="192.168.0.77",
            dst_ip="198.51.100.9",
            length=120,
            dst_port=443,
            is_tcp_syn=False,
            is_tcp_ack=True,
            is_dns_query=False,
            dns_qname=None,
        ),
    ]
    windows = extract_flow_windows(pkts, window_seconds=10, local_subnet="192.168.0.0/24")
    src_ips = {w.src_ip for w in windows}
    assert src_ips == {"185.220.101.4", "192.168.0.77"}


def test_aggregate_packets_to_windows_filters_inbound_service_replies() -> None:
    pkts = [
        {"src_ip": "142.251.150.2", "dst_ip": "192.168.0.30", "length": 1420, "src_port": 443, "dst_port": 52341, "tcp_flags": "PA"},
        {"src_ip": "185.220.101.4", "dst_ip": "192.168.0.30", "length": 60, "src_port": 443, "dst_port": 8080, "tcp_flags": "SYN"},
    ]
    windows = aggregate_packets_to_windows(
        pkts,
        "2026-12-25T03:00:00Z",
        "2026-12-25T03:00:10Z",
        local_subnet="192.168.0.0/24",
    )
    assert [w.src_ip for w in windows] == ["185.220.101.4"]


def test_rule_004_and_rule_005_ignore_multi_cdn_browsing_and_download_ack_streams() -> None:
    base = FlowWindow(
        window_start="2026-12-25T03:00:00Z",
        window_end="2026-12-25T03:00:10Z",
        src_ip="192.168.0.30",
        dst_ip_sample="142.251.150.2",
        packet_count=600,
        byte_count=750_000,
        unique_dst_ips=5,
        unique_dst_ports=1,
        syn_ack_ratio=0.0,
        avg_packet_size=1250.0,
        dns_query_count=0,
        max_dns_entropy=0.0,
    )
    assert not any(r.rule_id == "RULE-004" for r in evaluate_rules(base))

    single_exfil = base.model_copy(update={"unique_dst_ips": 1, "byte_count": 600_000, "avg_packet_size": 1400.0})
    assert any(r.rule_id == "RULE-004" for r in evaluate_rules(single_exfil))

    ack_stream = base.model_copy(update={"unique_dst_ips": 1, "packet_count": 600, "byte_count": 39_600, "avg_packet_size": 66.0, "syn_ack_ratio": 0.0})
    syn_flood = ack_stream.model_copy(update={"packet_count": 400, "byte_count": 24_000, "avg_packet_size": 60.0, "syn_ack_ratio": 15.0})
    huge_ack_flood = ack_stream.model_copy(update={"packet_count": 2000, "byte_count": 120_000, "avg_packet_size": 60.0})

    assert not any(r.rule_id == "RULE-005" for r in evaluate_rules(ack_stream))
    assert any(r.rule_id == "RULE-005" for r in evaluate_rules(syn_flood))
    assert any(r.rule_id == "RULE-005" for r in evaluate_rules(huge_ack_flood))


def test_rule_003_ignores_repeated_aws_alb_cname_and_detects_unique_dga() -> None:
    alb = "enti-moodle-pro-alb-1449425308.eu-west-1.elb.amazonaws.com"
    benign_qnames = [alb] * 6 + [
        "campus.enti.cat",
        "campus.enti.cat",
        "campus.enti.cat",
        "fonts.googleapis.com",
        "fonts.googleapis.com",
        "fonts.gstatic.com",
        "fonts.gstatic.com",
        "cdn.jsdelivr.net",
        "cdn.jsdelivr.net",
    ]
    benign_pkts = [
        PacketRecord(
            timestamp=1700000200.0 + idx * 0.1,
            src_ip="192.168.0.47",
            dst_ip="8.8.8.8",
            length=90,
            dst_port=53,
            is_dns_query=True,
            dns_qname=qname,
        )
        for idx, qname in enumerate(benign_qnames)
    ]
    benign_win = extract_flow_windows(benign_pkts, window_seconds=10)[0]
    assert benign_win.dns_query_count == 15
    assert benign_win.max_dns_entropy >= 4.0
    assert benign_win.high_entropy_dns_count == 1
    assert len(benign_win.to_feature_dict()) == 8
    assert "high_entropy_dns_count" not in benign_win.to_feature_dict()
    assert "high_entropy_dns_count" not in benign_win.model_dump()
    assert not any(r.rule_id == "RULE-003" for r in evaluate_rules(benign_win))

    dga_labels = [
        "a8f3k9m2p5q1z7w4",
        "b7g4j0n3r6t2y8v5",
        "c6h5l1o4s7u3x9a2",
        "d5i6m2p8t4v0w1z7",
        "e4j7n3q9u5w1x2a8",
        "f3k8o4r0v6x2y7b9",
    ]
    dga_pkts = [
        PacketRecord(
            timestamp=1700000210.0 + idx * 0.1,
            src_ip="192.168.0.77",
            dst_ip="8.8.8.8",
            length=95,
            dst_port=53,
            is_dns_query=True,
            dns_qname=f"{label}.evil.xyz",
        )
        for idx, label in enumerate(dga_labels)
    ]
    dga_win = extract_flow_windows(dga_pkts, window_seconds=10)[0]
    assert dga_win.high_entropy_dns_count == 6
    assert any(r.rule_id == "RULE-003" for r in evaluate_rules(dga_win))

    # FlowWindow sintetico sin high_entropy_dns_count mantiene fallback (compatibilidad test_stage6)
    legacy_win = benign_win.model_copy(update={"high_entropy_dns_count": None})
    assert any(r.rule_id == "RULE-003" for r in evaluate_rules(legacy_win))


def test_rule_005_ignores_browsing_with_residual_syn_dns_keeps_floods() -> None:
    download_with_syn_dns = FlowWindow(
        window_start="2026-12-25T17:30:00Z",
        window_end="2026-12-25T17:30:10Z",
        src_ip="192.168.0.47",
        dst_ip_sample="212.145.44.176",
        packet_count=600,
        byte_count=66_000,
        unique_dst_ips=2,
        unique_dst_ports=3,
        syn_ack_ratio=0.02,
        avg_packet_size=110.0,
        dns_query_count=2,
        max_dns_entropy=2.4,
    )
    multi_cdn_browsing = download_with_syn_dns.model_copy(
        update={
            "packet_count": 450,
            "byte_count": 157_500,
            "unique_dst_ips": 8,
            "syn_ack_ratio": 0.06,
            "avg_packet_size": 350.0,
            "dns_query_count": 18,
        }
    )
    udp_flood = download_with_syn_dns.model_copy(
        update={
            "packet_count": 500,
            "byte_count": 200_000,
            "unique_dst_ips": 1,
            "unique_dst_ports": 1,
            "syn_ack_ratio": 0.0,
            "avg_packet_size": 400.0,
            "dns_query_count": 0,
        }
    )
    dns_flood = download_with_syn_dns.model_copy(
        update={
            "packet_count": 400,
            "byte_count": 40_000,
            "unique_dst_ips": 1,
            "unique_dst_ports": 1,
            "syn_ack_ratio": 0.0,
            "avg_packet_size": 100.0,
            "dns_query_count": 300,
        }
    )

    assert not any(r.rule_id == "RULE-005" for r in evaluate_rules(download_with_syn_dns))
    assert not any(r.rule_id == "RULE-005" for r in evaluate_rules(multi_cdn_browsing))
    assert any(r.rule_id == "RULE-005" for r in evaluate_rules(udp_flood))
    assert any(r.rule_id == "RULE-005" for r in evaluate_rules(dns_flood))


def test_aggregate_packets_to_windows_counts_unique_high_entropy_dns() -> None:
    alb = "enti-moodle-pro-alb-1449425308.eu-west-1.elb.amazonaws.com"
    benign_qnames = [alb] * 6 + [
        "campus.enti.cat",
        "campus.enti.cat",
        "campus.enti.cat",
        "fonts.googleapis.com",
        "fonts.googleapis.com",
        "fonts.gstatic.com",
        "fonts.gstatic.com",
        "cdn.jsdelivr.net",
        "cdn.jsdelivr.net",
    ]
    benign_pkts = [
        {
            "src_ip": "192.168.0.47",
            "dst_ip": "8.8.8.8",
            "length": 90,
            "dst_port": 53,
            "dns_qry": qname,
        }
        for qname in benign_qnames
    ]
    benign_win = aggregate_packets_to_windows(
        benign_pkts,
        "2026-12-25T17:40:00Z",
        "2026-12-25T17:40:10Z",
        local_subnet="192.168.0.0/24",
    )[0]
    assert benign_win.dns_query_count == 15
    assert benign_win.max_dns_entropy >= 4.0
    assert benign_win.high_entropy_dns_count == 1
    assert not any(r.rule_id == "RULE-003" for r in evaluate_rules(benign_win))

    dga_labels = [
        "a8f3k9m2p5q1z7w4",
        "b7g4j0n3r6t2y8v5",
        "c6h5l1o4s7u3x9a2",
        "d5i6m2p8t4v0w1z7",
        "e4j7n3q9u5w1x2a8",
        "f3k8o4r0v6x2y7b9",
    ]
    dga_pkts = [
        {
            "src_ip": "192.168.0.77",
            "dst_ip": "8.8.8.8",
            "length": 95,
            "dst_port": 53,
            "dns_qry": f"{label}.evil.xyz",
        }
        for label in dga_labels
    ]
    dga_win = aggregate_packets_to_windows(
        dga_pkts,
        "2026-12-25T17:40:10Z",
        "2026-12-25T17:40:20Z",
        local_subnet="192.168.0.0/24",
    )[0]
    assert dga_win.high_entropy_dns_count == 6
    assert any(r.rule_id == "RULE-003" for r in evaluate_rules(dga_win))


def test_rule_005_allows_heavy_multi_cdn_browsing_blocks_distributed_floods() -> None:
    burst_cloudfront = FlowWindow(
        window_start="2026-12-25T17:57:50Z",
        window_end="2026-12-25T17:58:00Z",
        src_ip="192.168.0.47",
        dst_ip_sample="52.222.132.28",
        packet_count=1818,
        byte_count=538_325,
        unique_dst_ips=78,
        unique_dst_ports=7,
        syn_ack_ratio=0.114,
        avg_packet_size=296.1,
        dns_query_count=113,
        max_dns_entropy=3.81,
        high_entropy_dns_count=3,
    )
    burst_google = burst_cloudfront.model_copy(
        update={
            "dst_ip_sample": "142.251.150.4",
            "packet_count": 795,
            "byte_count": 254_511,
            "unique_dst_ips": 31,
            "unique_dst_ports": 18,
            "syn_ack_ratio": 0.101,
            "avg_packet_size": 320.1,
            "dns_query_count": 90,
            "max_dns_entropy": 4.19,
            "high_entropy_dns_count": 2,
        }
    )
    burst_cdn = burst_cloudfront.model_copy(
        update={
            "dst_ip_sample": "212.145.44.172",
            "packet_count": 1669,
            "byte_count": 517_526,
            "unique_dst_ips": 20,
            "unique_dst_ports": 10,
            "syn_ack_ratio": 0.062,
            "avg_packet_size": 310.1,
            "dns_query_count": 41,
            "max_dns_entropy": 3.85,
            "high_entropy_dns_count": 1,
        }
    )
    light_3ip_browsing = burst_cloudfront.model_copy(
        update={
            "packet_count": 450,
            "byte_count": 157_500,
            "unique_dst_ips": 3,
            "unique_dst_ports": 4,
            "syn_ack_ratio": 0.05,
            "avg_packet_size": 350.0,
            "dns_query_count": 15,
            "max_dns_entropy": 2.4,
            "high_entropy_dns_count": 0,
        }
    )
    dist_dns_flood = burst_cloudfront.model_copy(
        update={
            "packet_count": 400,
            "byte_count": 40_000,
            "unique_dst_ips": 6,
            "unique_dst_ports": 1,
            "syn_ack_ratio": 0.0,
            "avg_packet_size": 100.0,
            "dns_query_count": 300,
            "max_dns_entropy": 2.5,
            "high_entropy_dns_count": 0,
        }
    )
    dist_massive_flood = burst_cloudfront.model_copy(
        update={
            "packet_count": 3500,
            "byte_count": 1_050_000,
            "unique_dst_ips": 20,
            "unique_dst_ports": 2,
            "syn_ack_ratio": 0.0,
            "avg_packet_size": 300.0,
            "dns_query_count": 10,
            "max_dns_entropy": 2.0,
            "high_entropy_dns_count": 0,
        }
    )

    for benign in (burst_cloudfront, burst_google, burst_cdn, light_3ip_browsing):
        assert not any(r.rule_id == "RULE-005" for r in evaluate_rules(benign))
    assert any(r.rule_id == "RULE-005" for r in evaluate_rules(dist_dns_flood))
    assert any(r.rule_id == "RULE-005" for r in evaluate_rules(dist_massive_flood))

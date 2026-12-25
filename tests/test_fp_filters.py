"""Pruebas de regresión Fase 2A: filtrado de ruido, paridad ML+Scaler y RULE-002."""

from __future__ import annotations

import math

from src.db.models import FlowWindow
from src.ml.detector import AnomalyDetector
from src.ml.rules_engine import evaluate_rules
from src.sensor.feature_extractor import is_noise_ip
from src.sensor.live_capture import _score_window_ml, aggregate_packets_to_windows, process_packet_batch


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

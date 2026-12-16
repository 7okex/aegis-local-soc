"""Tests del Arquitecto Defensivo Multicapa (MITRE D3FEND + Subredes CIDR + Kernel Hardening)."""

from __future__ import annotations

import sqlite3

from src.agents.mitigation_architect import format_playbook_for_soar, generate_adaptive_defense_playbook
from src.ui.app import ensure_schema


def test_ddos_generates_volumetric_and_kernel_hardening_not_single_ip(tmp_path) -> None:
    db_file = str(tmp_path / "ddos.db")
    ensure_schema(db_file)

    with sqlite3.connect(db_file) as conn:
        for i in range(10):
            conn.execute(
                """
                INSERT INTO alerts (created_at, window_start, window_end, src_ip, dst_ip_sample, anomaly_score, features_json, status)
                VALUES ('2026-12-16T12:00:00Z', '2026-12-16T12:00:00Z', '2026-12-16T12:00:10Z', ?, '192.168.1.10', -0.7, '{}', 'NEW')
                """,
                (f"185.220.101.{10 + i}",),
            )
        conn.commit()

    pb = generate_adaptive_defense_playbook(
        src_ip="185.220.101.15",
        mitre_technique="T1498 - Network Denial of Service",
        features={"packet_count": 2500, "syn_ack_ratio": 18.0},
        db_path=db_file,
        use_llm=False,
    )
    assert pb.scope == "VOLUMETRIC_SERVICE"
    assert "185.220.101.0/24" in pb.target_cidr
    assert any("hashlimit" in r or "limit rate" in r for r in pb.firewall_rules)
    assert any("tcp_syncookies=1" in k for k in pb.kernel_hardening)


def test_dns_tunneling_locks_egress_dns_instead_of_naive_block(tmp_path) -> None:
    db_file = str(tmp_path / "dns.db")
    pb = generate_adaptive_defense_playbook(
        src_ip="192.168.1.88",
        mitre_technique="T1071.004 - Application Layer Protocol: DNS",
        features={"max_dns_entropy": 4.12, "dns_query_count": 40},
        db_path=db_file,
        use_llm=False,
    )
    assert pb.scope == "EGRESS_POLICY"
    assert "D3-DNSDL" in pb.mitre_d3fend
    assert any("53" in r for r in pb.firewall_rules)
    cmd_preview, rationale = format_playbook_for_soar(pb)
    assert "53" in cmd_preview
    assert "D3-DNSDL" in rationale

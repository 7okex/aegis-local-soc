"""Tests Fase 1 (Etapa 9): Enriquecimiento CTI con Cach? Local y Privacidad RFC 1918."""

from __future__ import annotations

from src.cti.enricher import (
    enrich_ip,
    is_public_routable_ip,
    parse_feed_ips,
    upsert_cti_indicator,
)


def test_privacy_guard_blocks_rfc1918_and_loopback(tmp_path) -> None:
    db_file = str(tmp_path / "cti_privacy.db")
    assert not is_public_routable_ip("192.168.1.25")
    assert not is_public_routable_ip("10.0.0.14")
    assert not is_public_routable_ip("172.16.5.9")
    assert not is_public_routable_ip("127.0.0.1")
    assert is_public_routable_ip("185.220.101.4")

    res = enrich_ip("192.168.1.25", db_path=db_file, allow_external_lookup=True)
    assert res["scope"] == "INTERNAL_PRIVATE"
    assert res["malicious"] is False
    assert res["source"] == "privacy_guard_rfc1918"


def test_parse_osint_feed_and_local_cache_hit(tmp_path) -> None:
    db_file = str(tmp_path / "cti_cache.db")
    sample_feed = """
    # Feodo Tracker C2 Blocklist
    192.168.1.10
    45.155.205.93
    103.27.109.217 ; Botnet C2
    invalid_line_here
    """
    ips = parse_feed_ips(sample_feed)
    assert ips == ["45.155.205.93", "103.27.109.217"]

    upsert_cti_indicator(
        db_path=db_file,
        indicator="45.155.205.93",
        source="feodo_tracker_c2",
        confidence_score=95,
        tags=["c2", "emotet"],
    )

    hit = enrich_ip("45.155.205.93", db_path=db_file, allow_external_lookup=False)
    assert hit["malicious"] is True
    assert hit["confidence_score"] == 95
    assert hit["source"] == "feodo_tracker_c2"
    assert "c2" in hit["tags"]

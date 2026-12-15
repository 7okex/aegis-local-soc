"""Módulo sensor de captura y extracción de características de red (Etapa 2)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from src.sensor.feature_extractor import (
        FEATURE_NAMES,
        compute_shannon_entropy,
        extract_flow_windows,
    )
    from src.sensor.pcap_reader import PacketRecord, read_pcap

__all__ = [
    "FEATURE_NAMES",
    "PacketRecord",
    "compute_shannon_entropy",
    "extract_flow_windows",
    "read_pcap",
]


def __getattr__(name: str) -> Any:
    if name in {"FEATURE_NAMES", "compute_shannon_entropy", "extract_flow_windows"}:
        from src.sensor import feature_extractor

        return getattr(feature_extractor, name)
    if name in {"PacketRecord", "read_pcap"}:
        from src.sensor import pcap_reader

        return getattr(pcap_reader, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

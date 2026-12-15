"""Módulo de Machine Learning para entrenamiento y detección de anomalías (Etapa 2)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from src.ml.detector import AnomalyDetector, detect_pcap
    from src.ml.trainer import (
        DEFAULT_CONFIG_PATH,
        generate_benign_training_data,
        load_settings,
        train_isolation_forest,
    )

__all__ = [
    "DEFAULT_CONFIG_PATH",
    "AnomalyDetector",
    "detect_pcap",
    "generate_benign_training_data",
    "load_settings",
    "train_isolation_forest",
]


def __getattr__(name: str) -> Any:
    if name in {"AnomalyDetector", "detect_pcap"}:
        from src.ml import detector

        return getattr(detector, name)
    if name in {
        "DEFAULT_CONFIG_PATH",
        "generate_benign_training_data",
        "load_settings",
        "train_isolation_forest",
    }:
        from src.ml import trainer

        return getattr(trainer, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

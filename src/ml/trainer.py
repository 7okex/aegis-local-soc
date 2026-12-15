"""Entrenamiento local de IsolationForest + StandardScaler sobre tráfico benigno."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
import yaml
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from src.db.models import FlowWindow
from src.sensor.feature_extractor import FEATURE_NAMES, extract_flow_windows
from src.sensor.pcap_reader import read_pcap

DEFAULT_CONFIG_PATH = "config/settings.yaml"


@dataclass(frozen=True, slots=True)
class TrainingResult:
    """Resumen de los artefactos generados durante el entrenamiento."""

    model_path: Path
    scaler_path: Path
    n_samples: int
    contamination: float
    random_state: int


def load_settings(config_path: str | Path = DEFAULT_CONFIG_PATH) -> dict[str, Any]:
    """Carga la configuración YAML del proyecto."""
    path = Path(config_path)
    if not path.is_file():
        raise FileNotFoundError(f"Archivo de configuración no encontrado: '{path}'")
    with path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"El archivo '{path}' no contiene un diccionario YAML válido.")
    return data


def windows_to_dataframe(windows: list[FlowWindow]) -> pd.DataFrame:
    """Convierte una lista de FlowWindow en un DataFrame con las 8 features ordenadas."""
    rows = [w.to_feature_dict() for w in windows]
    return pd.DataFrame(rows, columns=list(FEATURE_NAMES))


def generate_benign_training_data(
    n_samples: int = 1000,
    random_state: int = 42,
) -> pd.DataFrame:
    """Genera un dataset sintético de tráfico LAN benigno en ventanas de 10s."""
    rng = np.random.default_rng(random_state)

    packet_count = np.clip(rng.normal(loc=130.0, scale=45.0, size=n_samples), 20, 320).astype(int)
    avg_packet_size = np.clip(rng.normal(loc=360.0, scale=95.0, size=n_samples), 140.0, 950.0)
    byte_count = np.round(packet_count * avg_packet_size).astype(int)

    unique_dst_ips = np.clip(np.round(rng.normal(loc=2.5, scale=1.0, size=n_samples)), 1, 8).astype(int)
    unique_dst_ports = np.clip(
        np.round(rng.normal(loc=2.5, scale=1.0, size=n_samples)), 1, 7
    ).astype(int)
    syn_ack_ratio = np.clip(np.abs(rng.normal(loc=0.12, scale=0.18, size=n_samples)), 0.0, 1.0)
    dns_query_count = np.clip(
        np.round(rng.normal(loc=45.0, scale=22.0, size=n_samples)), 0, 110
    ).astype(int)
    max_dns_entropy = np.where(
        dns_query_count > 0,
        np.clip(rng.normal(loc=2.35, scale=0.45, size=n_samples), 0.0, 3.15),
        0.0,
    )

    return pd.DataFrame(
        {
            "packet_count": packet_count,
            "byte_count": byte_count,
            "unique_dst_ips": unique_dst_ips,
            "unique_dst_ports": unique_dst_ports,
            "syn_ack_ratio": np.round(syn_ack_ratio, 6),
            "avg_packet_size": np.round(avg_packet_size, 6),
            "dns_query_count": dns_query_count,
            "max_dns_entropy": np.round(max_dns_entropy, 6),
        },
        columns=list(FEATURE_NAMES),
    )


def train_isolation_forest(
    config_path: str | Path = DEFAULT_CONFIG_PATH,
    benign_pcap_path: str | Path | None = None,
    benign_windows: list[FlowWindow] | None = None,
    n_synthetic_samples: int = 1000,
) -> TrainingResult:
    """Entrena StandardScaler e IsolationForest y persiste ambos artefactos con joblib."""
    settings = load_settings(config_path)
    ml_cfg = settings["ml"]
    net_cfg = settings["network"]

    contamination = float(ml_cfg.get("contamination", 0.05))
    random_state = int(ml_cfg.get("random_state", 42))
    window_seconds = int(net_cfg.get("window_seconds", 10))
    model_path = Path(ml_cfg["model_path"])
    scaler_path = Path(ml_cfg["scaler_path"])

    frames: list[pd.DataFrame] = []
    if benign_pcap_path is not None:
        packets = read_pcap(benign_pcap_path)
        windows = extract_flow_windows(packets, window_seconds=window_seconds)
        if windows:
            frames.append(windows_to_dataframe(windows))

    if benign_windows:
        real_df = windows_to_dataframe(benign_windows)
        if not real_df.empty:
            # Pondera el tráfico real capturado (~250 muestras) frente al baseline sintético
            repeat_factor = max(1, 250 // len(real_df))
            frames.append(pd.concat([real_df] * repeat_factor, ignore_index=True))

    if n_synthetic_samples > 0 or not frames:
        frames.append(
            generate_benign_training_data(
                n_samples=max(n_synthetic_samples, 200),
                random_state=random_state,
            )
        )

    train_df = pd.concat(frames, ignore_index=True)
    x_matrix = train_df[list(FEATURE_NAMES)].to_numpy(dtype=np.float64)

    scaler = StandardScaler()
    x_scaled = scaler.fit_transform(x_matrix)

    model = IsolationForest(
        contamination=contamination,
        random_state=random_state,
        n_estimators=200,
    )
    model.fit(x_scaled)

    model_path.parent.mkdir(parents=True, exist_ok=True)
    scaler_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, model_path)
    joblib.dump(scaler, scaler_path)

    return TrainingResult(
        model_path=model_path,
        scaler_path=scaler_path,
        n_samples=len(train_df),
        contamination=contamination,
        random_state=random_state,
    )


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Entrena el modelo IsolationForest y StandardScaler para el SOC local."
    )
    parser.add_argument(
        "--config",
        default=DEFAULT_CONFIG_PATH,
        help="Ruta al archivo settings.yaml",
    )
    parser.add_argument(
        "--pcap",
        default=None,
        help="Ruta opcional a un archivo .pcap de tráfico exclusivamente benigno",
    )
    parser.add_argument(
        "--samples",
        type=int,
        default=1000,
        help="Número de ventanas benignas sintéticas de referencia",
    )
    return parser.parse_args()


if __name__ == "__main__":
    args = _parse_args()
    result = train_isolation_forest(
        config_path=args.config,
        benign_pcap_path=args.pcap,
        n_synthetic_samples=args.samples,
    )
    print(
        f"[OK] Modelo entrenado ({result.n_samples} muestras, "
        f"contamination={result.contamination}, random_state={result.random_state})"
    )
    print(f"     Modelo: {result.model_path}")
    print(f"     Scaler: {result.scaler_path}")

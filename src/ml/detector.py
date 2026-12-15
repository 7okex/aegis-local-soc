"""Detector de anomalías basado en IsolationForest y persistencia en SQLite."""

from __future__ import annotations

import argparse
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from src.db.database import init_db, insert_alert
from src.db.models import AlertRecord, FlowWindow
from src.ml.trainer import DEFAULT_CONFIG_PATH, load_settings
from src.sensor.feature_extractor import extract_flow_windows
from src.sensor.pcap_reader import read_pcap


class AnomalyDetector:
    """Evalúa ventanas FlowWindow con IsolationForest y registra alertas en SQLite."""

    def __init__(self, config_path: str | Path = DEFAULT_CONFIG_PATH) -> None:
        settings = load_settings(config_path)
        ml_cfg = settings["ml"]
        net_cfg = settings["network"]
        db_cfg = settings["database"]

        self.anomaly_threshold = float(ml_cfg.get("anomaly_threshold", -0.05))
        self.window_seconds = int(net_cfg.get("window_seconds", 10))
        self.db_path = str(db_cfg.get("db_path", "data/soc.db"))
        self.model_path = Path(ml_cfg["model_path"])
        self.scaler_path = Path(ml_cfg["scaler_path"])

        if not self.model_path.is_file() or not self.scaler_path.is_file():
            raise FileNotFoundError(
                "Artefactos ML no encontrados. Ejecuta primero `python -m src.ml.trainer`."
            )

        self.model: IsolationForest = joblib.load(self.model_path)
        self.scaler: StandardScaler = joblib.load(self.scaler_path)

    def score_windows(self, windows: list[FlowWindow]) -> list[tuple[FlowWindow, float]]:
        """Calcula el score de IsolationForest (decision_function) para cada FlowWindow."""
        if not windows:
            return []

        x_matrix = np.asarray([w.to_feature_vector() for w in windows], dtype=np.float64)
        x_scaled = self.scaler.transform(x_matrix)
        scores = self.model.decision_function(x_scaled)
        return [(window, float(score)) for window, score in zip(windows, scores, strict=True)]

    def _collect_and_persist_alerts(
        self,
        scored: list[tuple[FlowWindow, float]],
        persist: bool,
    ) -> list[AlertRecord]:
        """Filtra las ventanas anómalas y opcionalmente las persiste en SQLite."""
        if persist:
            init_db(self.db_path)

        alerts: list[AlertRecord] = []
        for window, score in scored:
            if score < self.anomaly_threshold:
                alert = AlertRecord.from_flow_window(window, anomaly_score=score)
                if persist:
                    alert.id = insert_alert(alert, db_path=self.db_path)
                alerts.append(alert)
        return alerts

    def detect_anomalies(
        self,
        windows: list[FlowWindow],
        persist: bool = True,
    ) -> list[AlertRecord]:
        """Filtra ventanas por debajo de `anomaly_threshold` y las inserta en `alerts`."""
        scored = self.score_windows(windows)
        return self._collect_and_persist_alerts(scored, persist=persist)

    def analyze_pcap(
        self,
        pcap_path: str | Path,
        persist: bool = True,
    ) -> tuple[list[tuple[FlowWindow, float]], list[AlertRecord]]:
        """Ejecuta el pipeline completo PCAP -> FlowWindow -> IsolationForest -> SQLite."""
        packets = read_pcap(pcap_path)
        windows = extract_flow_windows(packets, window_seconds=self.window_seconds)
        scored = self.score_windows(windows)
        alerts = self._collect_and_persist_alerts(scored, persist=persist)
        return scored, alerts


def detect_pcap(
    pcap_path: str | Path,
    config_path: str | Path = DEFAULT_CONFIG_PATH,
    persist: bool = True,
) -> list[AlertRecord]:
    """Función auxiliar para analizar un archivo .pcap y devolver las alertas detectadas."""
    detector = AnomalyDetector(config_path=config_path)
    _, alerts = detector.analyze_pcap(pcap_path=pcap_path, persist=persist)
    return alerts


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Evalúa un archivo PCAP con IsolationForest y guarda anomalías en SQLite."
    )
    parser.add_argument(
        "--pcap",
        default="data/sample_pcaps/demo_mixed.pcap",
        help="Ruta al archivo .pcap a analizar",
    )
    parser.add_argument(
        "--config",
        default=DEFAULT_CONFIG_PATH,
        help="Ruta al archivo settings.yaml",
    )
    parser.add_argument(
        "--no-persist",
        action="store_true",
        help="Evalúa sin insertar alertas en SQLite",
    )
    return parser.parse_args()


if __name__ == "__main__":
    args = _parse_args()
    detector = AnomalyDetector(config_path=args.config)
    scored_windows, detected_alerts = detector.analyze_pcap(
        pcap_path=args.pcap,
        persist=not args.no_persist,
    )
    print(
        f"[OK] Analizadas {len(scored_windows)} ventanas desde '{args.pcap}' "
        f"(umbral={detector.anomaly_threshold}):"
    )
    for window, score in scored_windows:
        flag = "ANOMALY" if score < detector.anomaly_threshold else "NORMAL "
        print(
            f"  [{flag}] {window.window_start}..{window.window_end} "
            f"src={window.src_ip:<15} score={score:+.6f} "
            f"pkts={window.packet_count:<4} ports={window.unique_dst_ports:<3} "
            f"syn_ack={window.syn_ack_ratio:<7.3f} dns_ent={window.max_dns_entropy:.3f}"
        )
    print(f"[OK] Alertas generadas: {len(detected_alerts)}")
    for alert in detected_alerts:
        print(
            f"     -> alert_id={alert.id} src_ip={alert.src_ip} "
            f"score={alert.anomaly_score} status={alert.status}"
        )

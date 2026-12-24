"""Bootstrap idempotente para preparar Aegis Local SOC tras un clon limpio."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

import yaml

from scripts.generate_demo_pcap import build_demo_pcap
from src.db.database import DEFAULT_DB_PATH, init_db
from src.ml.trainer import DEFAULT_CONFIG_PATH, train_isolation_forest

DEFAULT_PCAP_PATH = "data/sample_pcaps/demo_mixed.pcap"


def _load_paths(config_path: Path) -> dict[str, Path]:
    cfg: dict[str, Any] = {}
    if config_path.is_file():
        cfg = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
    ml_cfg = cfg.get("ml") or {}
    db_cfg = cfg.get("database") or {}
    return {
        "model_path": Path(ml_cfg.get("model_path", "data/models/isolation_forest.joblib")),
        "scaler_path": Path(ml_cfg.get("scaler_path", "data/models/scaler.joblib")),
        "db_path": Path(db_cfg.get("db_path", DEFAULT_DB_PATH)),
    }


def bootstrap_local_env(
    config_path: str | Path = DEFAULT_CONFIG_PATH,
    pcap_path: str | Path = DEFAULT_PCAP_PATH,
    db_path: str | Path | None = None,
    samples: int = 1000,
    force: bool = False,
) -> dict[str, str]:
    """Crea carpetas locales, PCAP demo, modelo ML y esquema SQLite sin sobreescribir salvo --force."""
    cfg_file = Path(config_path)
    paths = _load_paths(cfg_file)
    target_pcap = Path(pcap_path)
    target_model = paths["model_path"]
    target_scaler = paths["scaler_path"]
    target_db = Path(db_path) if db_path is not None else paths["db_path"]

    for folder in (target_pcap.parent, target_model.parent, target_scaler.parent, target_db.parent, Path("reports")):
        folder.mkdir(parents=True, exist_ok=True)

    if force or not target_pcap.is_file():
        generated = build_demo_pcap(output_path=str(target_pcap))
        print(f"[OK] PCAP demo generado: {generated} ({generated.stat().st_size} bytes)")
    else:
        print(f"[SKIP] PCAP demo existente: {target_pcap}")

    if force or not (target_model.is_file() and target_scaler.is_file()):
        result = train_isolation_forest(
            config_path=cfg_file,
            n_synthetic_samples=samples,
        )
        print(
            f"[OK] Modelo entrenado ({result.n_samples} muestras, "
            f"contamination={result.contamination}, random_state={result.random_state})"
        )
        print(f"     Modelo: {result.model_path} | Scaler: {result.scaler_path}")
    else:
        print(f"[SKIP] Modelo y scaler existentes: {target_model}, {target_scaler}")

    journal_mode = init_db(db_path=str(target_db))
    print(f"[OK] SQLite listo: {target_db} (journal_mode={journal_mode})")

    return {
        "pcap": str(target_pcap),
        "model": str(target_model),
        "scaler": str(target_scaler),
        "db": str(target_db),
        "journal_mode": journal_mode,
    }


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Prepara artefactos locales de Aegis Local SOC.")
    parser.add_argument("--config", default=str(DEFAULT_CONFIG_PATH), help="Ruta a config/settings.yaml")
    parser.add_argument("--pcap-out", default=DEFAULT_PCAP_PATH, help="Ruta de salida para demo_mixed.pcap")
    parser.add_argument("--db-path", default=None, help="Sobrescribe database.db_path de settings.yaml")
    parser.add_argument("--samples", type=int, default=1000, help="Muestras benignas sintéticas si se entrena")
    parser.add_argument("--force", action="store_true", help="Regenera PCAP y modelo aunque ya existan")
    return parser.parse_args()


if __name__ == "__main__":
    args = _parse_args()
    bootstrap_local_env(
        config_path=args.config,
        pcap_path=args.pcap_out,
        db_path=args.db_path,
        samples=args.samples,
        force=args.force,
    )

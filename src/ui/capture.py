"""Helpers de detección de interfaces y captura en vivo con tshark."""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from src.db.database import ensure_schema
from src.ui.queries import MODEL_PATH, _log_audit, fetch_alerts


def _decode_cli_bytes(raw: bytes) -> str:
    if not raw:
        return ""
    for enc in ("utf-8", "cp850", "cp1252"):
        try:
            text = raw.decode(enc)
            if "Ã" in text:
                try:
                    return text.encode("latin-1").decode("utf-8")
                except Exception:
                    pass
            return text
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def _detect_network_interfaces() -> list[tuple[str, str]]:
    """Devuelve lista limpia de (id_tshark, etiqueta_legible) usando tshark -D."""
    try:
        proc = subprocess.run(
            ["tshark", "-D"],
            capture_output=True,
            timeout=6,
            check=False,
        )
        stdout_text = _decode_cli_bytes(proc.stdout or b"")
        interfaces: list[tuple[str, str]] = []
        for raw_line in stdout_text.splitlines():
            line = raw_line.strip()
            m = re.match(r"^(\d+)\.\s+(.+)$", line)
            if m:
                idx, desc = m.group(1), m.group(2)
                paren = re.search(r"\(([^()]+)\)\s*$", desc)
                name = paren.group(1).replace("*", "").strip() if paren else desc[:42]
                interfaces.append((idx, f"{idx}. {name}"))
        if interfaces:
            return interfaces
    except Exception:
        pass
    return [("1", "1. Interfaz por defecto (tshark)")]


def _run_live_tshark_capture(
    db_path: str,
    interface_id: str,
    duration_sec: int = 8,
    windows_count: int = 1,
) -> dict[str, Any]:
    """Captura tráfico real con tshark, extrae 8 features y evalúa IsolationForest."""
    ensure_schema(db_path)
    total_packets = 0
    total_alerts_before = len(fetch_alerts(db_path, limit=5000))

    from src.ml.detector import detect_anomalies_in_pcap

    for _ in range(max(1, int(windows_count))):
        tmp_fd, tmp_pcap = tempfile.mkstemp(prefix="aegis_live_", suffix=".pcap")
        os.close(tmp_fd)
        try:
            cmd = [
                "tshark",
                "-i",
                str(interface_id),
                "-a",
                f"duration:{int(duration_sec)}",
                "-F",
                "pcap",
                "-w",
                tmp_pcap,
            ]
            subprocess.run(cmd, capture_output=True, timeout=int(duration_sec) + 12, check=False)
            if Path(tmp_pcap).is_file() and Path(tmp_pcap).stat().st_size > 24:
                res = detect_anomalies_in_pcap(
                    pcap_path=tmp_pcap,
                    model_path=MODEL_PATH,
                    db_path=db_path,
                )
                if isinstance(res, dict):
                    total_packets += int(res.get("packets_processed", res.get("total_packets", 0)))
        finally:
            try:
                Path(tmp_pcap).unlink(missing_ok=True)
            except Exception:
                pass

    total_alerts_after = len(fetch_alerts(db_path, limit=5000))
    new_alerts = max(0, total_alerts_after - total_alerts_before)
    _log_audit(
        db_path,
        "LIVE_SENSOR_TSHARK",
        "LIVE_CAPTURE_BATCH",
        f"iface:{interface_id}",
        f"Ventanas={windows_count} ({duration_sec}s) | Paquetes={total_packets} | Nuevas alertas={new_alerts}",
    )
    return {
        "packets": total_packets,
        "new_alerts": new_alerts,
        "windows": windows_count,
    }

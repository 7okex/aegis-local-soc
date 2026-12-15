"""Captura de tráfico de red en vivo mediante `tshark -T fields`, extracción de 8 features y ML."""

from __future__ import annotations

import argparse
import math
import shutil
import subprocess
import sys
from collections import defaultdict
from pathlib import Path
from typing import Iterable

from src.db.models import AlertRecord
from src.ml.detector import AnomalyDetector
from src.ml.trainer import DEFAULT_CONFIG_PATH, TrainingResult, load_settings, train_isolation_forest
from src.sensor.feature_extractor import extract_flow_windows, is_noise_packet
from src.sensor.pcap_reader import PacketRecord

_TSHARK_FIELDS: tuple[str, ...] = (
    "frame.time_epoch",
    "ip.src",
    "ipv6.src",
    "ip.dst",
    "ipv6.dst",
    "frame.len",
    "tcp.dstport",
    "udp.dstport",
    "tcp.flags.syn",
    "tcp.flags.ack",
    "dns.flags.response",
    "dns.qry.name",
)
_TRUTHY_FLAGS = frozenset({"1", "true", "yes"})


class TsharkNotFoundError(FileNotFoundError):
    """Error específico cuando el binario `tshark` no está disponible en el PATH."""


def build_tshark_command(
    interface: str,
    tshark_bin: str = "tshark",
    duration_seconds: int | None = None,
) -> list[str]:
    """Construye la lista segura de argumentos para ejecutar `tshark -T fields` sin shell."""
    cmd = [
        tshark_bin,
        "-l",
        "-n",
        "-i",
        interface,
        "-T",
        "fields",
        "-E",
        "separator=\t",
        "-E",
        "occurrence=f",
        "-E",
        "header=n",
    ]
    for field in _TSHARK_FIELDS:
        cmd.extend(["-e", field])
    if duration_seconds is not None and duration_seconds > 0:
        cmd.extend(["-a", f"duration:{int(duration_seconds)}"])
    return cmd


def _parse_optional_int(raw: str) -> int | None:
    cleaned = raw.strip()
    if not cleaned:
        return None
    try:
        return int(cleaned.split(",")[0])
    except ValueError:
        return None


def _is_flag_set(raw: str) -> bool:
    return raw.strip().lower() in _TRUTHY_FLAGS


def parse_tshark_line(line: str) -> PacketRecord | None:
    """Convierte una línea TSV emitida por `tshark -T fields` en `PacketRecord`."""
    stripped = line.rstrip("\r\n")
    if not stripped:
        return None

    parts = stripped.split("\t")
    if len(parts) < len(_TSHARK_FIELDS):
        parts.extend([""] * (len(_TSHARK_FIELDS) - len(parts)))

    (
        raw_ts,
        ip4_src,
        ip6_src,
        ip4_dst,
        ip6_dst,
        raw_len,
        raw_tcp_dport,
        raw_udp_dport,
        raw_syn,
        raw_ack,
        raw_dns_resp,
        raw_dns_qname,
    ) = parts[: len(_TSHARK_FIELDS)]

    src_ip = ip4_src.strip() or ip6_src.strip()
    dst_ip = ip4_dst.strip() or ip6_dst.strip()
    if not src_ip or not dst_ip:
        return None

    try:
        timestamp = float(raw_ts.strip())
        length = int(raw_len.strip())
    except ValueError:
        return None

    tcp_dport = _parse_optional_int(raw_tcp_dport)
    udp_dport = _parse_optional_int(raw_udp_dport)
    dst_port = tcp_dport if tcp_dport is not None else udp_dport

    is_tcp_syn = _is_flag_set(raw_syn)
    is_tcp_ack = _is_flag_set(raw_ack)

    # Solo consideramos consultas DNS (dns.flags.response == 0 / vacío)
    is_dns_response = _is_flag_set(raw_dns_resp)
    cleaned_qname = raw_dns_qname.strip().rstrip(".").lower()
    dns_qname = None if is_dns_response or not cleaned_qname else cleaned_qname
    is_dns_query = (dst_port == 53 and not is_dns_response) or dns_qname is not None

    return PacketRecord(
        timestamp=timestamp,
        src_ip=src_ip,
        dst_ip=dst_ip,
        length=max(0, length),
        dst_port=dst_port,
        is_tcp_syn=is_tcp_syn,
        is_tcp_ack=is_tcp_ack,
        is_dns_query=is_dns_query,
        dns_qname=dns_qname,
    )


def ensure_tshark_available() -> str:
    """Comprueba que `tshark` esté en el PATH o lanza TsharkNotFoundError con guía clara."""
    resolved = shutil.which("tshark")
    if resolved is None:
        raise TsharkNotFoundError(
            "No se encontró el ejecutable 'tshark' en el PATH del sistema.\n"
            "Instala Wireshark/tshark para usar la captura en vivo:\n"
            "  - Windows: instala Wireshark (incluye tshark y Npcap) y añade su carpeta al PATH.\n"
            "  - Linux (Debian/Ubuntu): `sudo apt-get install tshark`."
        )
    return resolved


def _flush_packets(
    packets: Iterable[PacketRecord],
    detector: AnomalyDetector,
    window_seconds: int,
    persist: bool,
) -> tuple[int, list[AlertRecord]]:
    """Evalúa un lote de paquetes cerrados con IsolationForest y guarda alertas NEW."""
    packet_list = list(packets)
    if not packet_list:
        return 0, []

    windows = extract_flow_windows(packet_list, window_seconds=window_seconds)
    alerts = detector.detect_anomalies(windows, persist=persist)
    for alert in alerts:
        print(
            f"[ALERTA NEW] id={alert.id} ts={alert.timestamp} src_ip={alert.src_ip} "
            f"dst={alert.dst_ip_sample} score={alert.anomaly_score:+.6f}"
        )
    return len(windows), alerts


def run_live_capture(
    config_path: str | Path = DEFAULT_CONFIG_PATH,
    interface: str | None = None,
    duration_seconds: int | None = None,
    persist: bool = True,
) -> tuple[int, list[AlertRecord]]:
    """Inicia la captura en tiempo real con tshark, evalúa ventanas de 10s y persiste en SQLite."""
    tshark_bin = ensure_tshark_available()
    settings = load_settings(config_path)
    net_cfg = settings.get("network", {})

    target_interface = interface or str(net_cfg.get("interface", "eth0"))
    window_seconds = int(net_cfg.get("window_seconds", 10))
    detector = AnomalyDetector(config_path=config_path)

    cmd = build_tshark_command(
        interface=target_interface,
        tshark_bin=tshark_bin,
        duration_seconds=duration_seconds,
    )
    print(
        f"[OK] Iniciando captura en vivo en interfaz '{target_interface}' "
        f"(ventana={window_seconds}s, umbral={detector.anomaly_threshold}, persist={persist}). "
        "Pulsa Ctrl+C para detener."
    )

    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
    )

    buckets: dict[float, list[PacketRecord]] = defaultdict(list)
    total_windows = 0
    all_alerts: list[AlertRecord] = []

    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            record = parse_tshark_line(line)
            if record is None or is_noise_packet(record):
                continue

            bucket_ts = float(math.floor(record.timestamp / window_seconds) * window_seconds)
            buckets[bucket_ts].append(record)

            completed = [b for b in sorted(buckets.keys()) if b < bucket_ts]
            for old_bucket in completed:
                batch = buckets.pop(old_bucket)
                win_count, batch_alerts = _flush_packets(
                    batch, detector=detector, window_seconds=window_seconds, persist=persist
                )
                total_windows += win_count
                all_alerts.extend(batch_alerts)

        proc.wait()
        if proc.returncode not in (0, None):
            stderr_text = proc.stderr.read().strip() if proc.stderr else ""
            if stderr_text:
                print(f"[AVISO] tshark finalizó con código {proc.returncode}: {stderr_text}")
    except KeyboardInterrupt:
        print("\n[INFO] Interrupción Ctrl+C recibida. Deteniendo tshark y volcando ventanas...")
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
    finally:
        for remaining_bucket in sorted(buckets.keys()):
            batch = buckets.pop(remaining_bucket)
            win_count, batch_alerts = _flush_packets(
                batch, detector=detector, window_seconds=window_seconds, persist=persist
            )
            total_windows += win_count
            all_alerts.extend(batch_alerts)

        if proc.stdout:
            proc.stdout.close()
        if proc.stderr:
            proc.stderr.close()

    print(
        f"[OK] Captura finalizada. Ventanas evaluadas: {total_windows} | "
        f"Alertas generadas: {len(all_alerts)}"
    )
    return total_windows, all_alerts


def record_baseline(
    duration_seconds: int,
    config_path: str | Path = DEFAULT_CONFIG_PATH,
    interface: str | None = None,
) -> TrainingResult:
    """Captura tráfico real limpio durante N segundos y reentrena IsolationForest."""
    if duration_seconds <= 0:
        raise ValueError("duration_seconds debe ser un entero positivo.")

    tshark_bin = ensure_tshark_available()
    settings = load_settings(config_path)
    net_cfg = settings.get("network", {})
    target_interface = interface or str(net_cfg.get("interface", "eth0"))
    window_seconds = int(net_cfg.get("window_seconds", 10))

    cmd = build_tshark_command(
        interface=target_interface,
        tshark_bin=tshark_bin,
        duration_seconds=duration_seconds,
    )
    print(
        f"[OK] Grabando baseline real durante {duration_seconds}s en '{target_interface}' "
        "(ignorando broadcast/multicast/link-local). Pulsa Ctrl+C para finalizar antes."
    )

    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
    )

    captured_packets: list[PacketRecord] = []
    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            record = parse_tshark_line(line)
            if record is None or is_noise_packet(record):
                continue
            captured_packets.append(record)
        proc.wait()
        if proc.returncode not in (0, None):
            stderr_text = proc.stderr.read().strip() if proc.stderr else ""
            if stderr_text:
                print(f"[AVISO] tshark finalizó con código {proc.returncode}: {stderr_text}")
    except KeyboardInterrupt:
        print("\n[INFO] Ctrl+C recibido. Procesando tráfico capturado hasta el momento...")
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
    finally:
        if proc.stdout:
            proc.stdout.close()
        if proc.stderr:
            proc.stderr.close()

    windows = extract_flow_windows(captured_packets, window_seconds=window_seconds)
    if not windows:
        raise RuntimeError(
            "No se capturó tráfico unicast válido para construir ventanas de baseline. "
            "Verifica la interfaz configurada y los permisos de captura."
        )

    result = train_isolation_forest(
        config_path=config_path,
        benign_windows=windows,
    )
    print(
        f"[OK] Baseline reentrenado con {len(captured_packets)} paquetes unicast "
        f"({len(windows)} ventanas reales + sintético, total={result.n_samples} muestras)."
    )
    print(f"     Modelo: {result.model_path}")
    print(f"     Scaler: {result.scaler_path}")
    return result


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Sensor de red en tiempo real con tshark -T fields e IsolationForest."
    )
    parser.add_argument("--config", default=DEFAULT_CONFIG_PATH, help="Ruta a settings.yaml")
    parser.add_argument("--interface", default=None, help="Interfaz de red (sobrescribe settings.yaml)")
    parser.add_argument(
        "--duration",
        type=int,
        default=None,
        help="Duración máxima de captura en segundos (opcional)",
    )
    parser.add_argument(
        "--record-baseline",
        type=int,
        default=None,
        metavar="SEGUNDOS",
        help="Graba tráfico benigno real durante N segundos y reentrena IsolationForest",
    )
    parser.add_argument(
        "--no-persist",
        action="store_true",
        help="Evalúa ventanas sin insertar alertas en SQLite",
    )
    return parser.parse_args()


if __name__ == "__main__":
    args = _parse_args()
    try:
        if args.record_baseline is not None:
            record_baseline(
                duration_seconds=args.record_baseline,
                config_path=args.config,
                interface=args.interface,
            )
        else:
            run_live_capture(
                config_path=args.config,
                interface=args.interface,
                duration_seconds=args.duration,
                persist=not args.no_persist,
            )
    except (TsharkNotFoundError, RuntimeError, ValueError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        sys.exit(1)

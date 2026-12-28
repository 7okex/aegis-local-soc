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
from src.sensor.feature_extractor import is_inbound_service_reply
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
    "tcp.srcport",
    "udp.srcport",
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
        raw_tcp_sport,
        raw_udp_sport,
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

    tcp_sport = _parse_optional_int(raw_tcp_sport)
    udp_sport = _parse_optional_int(raw_udp_sport)
    src_port = tcp_sport if tcp_sport is not None else udp_sport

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
        src_port=src_port,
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
    local_subnet: str | None = None,
) -> tuple[int, list[AlertRecord]]:
    """Evalúa un lote de paquetes cerrados con IsolationForest y guarda alertas NEW."""
    packet_list = list(packets)
    if not packet_list:
        return 0, []

    windows = extract_flow_windows(
        packet_list,
        window_seconds=window_seconds,
        local_subnet=local_subnet,
    )
    alerts = detector.detect_anomalies(windows, persist=persist)
    for alert in alerts:
        import json as _alert_json
        try:
            _payload = _alert_json.loads(alert.features_json or "{}")
            _rids = [r.get("rule_id") for r in _payload.get("matched_rules", []) if isinstance(r, dict)]
        except ValueError:
            _rids = []
        _rule_tag = f" rules={_rids}" if _rids else " rules=[ML]"
        print(
            f"[ALERTA NEW] id={alert.id} ts={alert.timestamp} src_ip={alert.src_ip} "
            f"dst={alert.dst_ip_sample} score={alert.anomaly_score:+.6f}{_rule_tag}"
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
    local_subnet = str(net_cfg.get("local_subnet", "")).strip() or None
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
            if record is None or is_noise_packet(record, local_subnet=local_subnet) or is_inbound_service_reply(record, local_subnet=local_subnet):
                continue

            bucket_ts = float(math.floor(record.timestamp / window_seconds) * window_seconds)
            buckets[bucket_ts].append(record)

            completed = [b for b in sorted(buckets.keys()) if b < bucket_ts]
            for old_bucket in completed:
                batch = buckets.pop(old_bucket)
                win_count, batch_alerts = _flush_packets(
                    batch, detector=detector, window_seconds=window_seconds, persist=persist, local_subnet=local_subnet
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
                batch, detector=detector, window_seconds=window_seconds, persist=persist, local_subnet=local_subnet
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
    local_subnet = str(net_cfg.get("local_subnet", "")).strip() or None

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
            if record is None or is_noise_packet(record, local_subnet=local_subnet) or is_inbound_service_reply(record, local_subnet=local_subnet):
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

    windows = extract_flow_windows(captured_packets, window_seconds=window_seconds, local_subnet=local_subnet)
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




# ---------------------------------------------------------------------------
# FASE 3 (ETAPA 11): SENSOR EN VIVO (VENTANAS 10S + ENTROPÍA DNS + CTI + WEBHOOK)
# ---------------------------------------------------------------------------
from collections import Counter as _Counter, defaultdict as _defaultdict
from datetime import datetime as _dt, timezone as _tz
import json as _json
import math as _math
from pathlib import Path as _Path
import shutil as _shutil
import sqlite3 as _sqlite3
import subprocess as _subprocess
import time as _time
from typing import Any as _Any

from src.alerts.notifier import send_webhook_alert as _send_webhook_alert
from src.cti.enricher import enrich_ip as _enrich_ip
from src.db.models import FlowWindow as _FlowWindow
from src.ml.rules_engine import (
    combine_hybrid_score as _combine_hybrid_score,
    evaluate_rules as _evaluate_rules,
)


def compute_shannon_entropy(text: str) -> float:
    """Calcula entropía de Shannon (bits) para detectar subdominios DGA o túneles DNS."""
    clean = (text or "").strip().lower()
    if not clean:
        return 0.0
    counts = _Counter(clean)
    length = len(clean)
    return round(-sum((c / length) * _math.log2(c / length) for c in counts.values()), 4)


from src.sensor.feature_extractor import (
    HIGH_ENTROPY_DNS_THRESHOLD as _HIGH_ENTROPY_DNS_THRESHOLD,
    compute_subdomain_entropy as _compute_subdomain_entropy,
)


def aggregate_packets_to_windows(
    packets: list[dict[str, _Any]],
    window_start: str,
    window_end: str,
    local_subnet: str | None = None,
) -> list[_FlowWindow]:
    """Agrupa paquetes crudos por IP de origen en objetos FlowWindow de 8 métricas."""
    from src.sensor.feature_extractor import is_noise_ip as _is_noise_ip

    grouped: dict[str, list[dict[str, _Any]]] = _defaultdict(list)
    for pkt in packets:
        src = str(pkt.get("src_ip") or "").strip()
        dst = str(pkt.get("dst_ip") or "").strip()
        if not src or _is_noise_ip(src, local_subnet=local_subnet):
            continue
        if dst and _is_noise_ip(dst, local_subnet=local_subnet):
            continue
        raw_sp = pkt.get("src_port")
        raw_dp = pkt.get("dst_port")
        if local_subnet and dst and raw_sp not in (None, "") and raw_dp not in (None, ""):
            try:
                sp_val, dp_val = int(raw_sp), int(raw_dp)
            except (TypeError, ValueError):
                sp_val = dp_val = -1
            if sp_val >= 0 and dp_val >= 0:
                flags_u = str(pkt.get("tcp_flags", "")).upper()
                is_syn_f = flags_u in {"SYN", "SYN-ACK", "SYN,ACK", "0X0002", "2", "0X0012", "18"} or (
                    bool(flags_u) and set(flags_u) <= set("FSRPAUEC") and "S" in flags_u
                )
                is_ack_f = "A" in flags_u or flags_u in {"0X0010", "16", "0X0012", "18"}
                is_dns_f = bool(pkt.get("dns_qry")) or (
                    dp_val == 53 and not bool(pkt.get("is_dns_response"))
                )
                probe = PacketRecord(
                    timestamp=0.0,
                    src_ip=src,
                    dst_ip=dst,
                    length=0,
                    dst_port=dp_val,
                    is_tcp_syn=is_syn_f,
                    is_tcp_ack=is_ack_f,
                    is_dns_query=is_dns_f,
                    src_port=sp_val,
                )
                if is_inbound_service_reply(probe, local_subnet=local_subnet):
                    continue
        grouped[src].append(pkt)

    windows: list[_FlowWindow] = []
    for src_ip, pkts in grouped.items():
        pkt_count = len(pkts)
        byte_count = sum(int(p.get("length", 60) or 60) for p in pkts)
        dst_ip_counts = _Counter(str(p.get("dst_ip")).strip() for p in pkts if p.get("dst_ip"))
        dst_ips = set(dst_ip_counts.keys())
        dst_ports = {int(p.get("dst_port")) for p in pkts if p.get("dst_port") is not None}
        syn_count = sum(
            1 for p in pkts if str(p.get("tcp_flags", "")).upper() in {"S", "SYN", "0x0002", "2"}
        )
        ack_count = sum(
            1
            for p in pkts
            if "A" in str(p.get("tcp_flags", "")).upper()
            or str(p.get("tcp_flags", "")) in {"0x0010", "16"}
        )
        syn_ack_ratio = round(syn_count / (ack_count + 1), 6)
        avg_pkt_size = round(byte_count / max(pkt_count, 1), 2)

        dns_queries = [str(p.get("dns_qry") or "") for p in pkts if p.get("dns_qry")]
        max_ent = max((compute_shannon_entropy(q.split(".")[0]) for q in dns_queries), default=0.0)
        dst_sample = dst_ip_counts.most_common(1)[0][0] if dst_ip_counts else "0.0.0.0"

        high_ent_labels: set[str] = set()
        for p in pkts:
            raw_q = str(p.get("dns_qry") or p.get("dns_qname") or "").strip().rstrip(".").lower()
            if not raw_q:
                continue
            label = raw_q.split(".")[0]
            if label and _compute_subdomain_entropy(raw_q) >= _HIGH_ENTROPY_DNS_THRESHOLD:
                high_ent_labels.add(label)
        high_ent_dns_count = len(high_ent_labels)

        windows.append(
            _FlowWindow(
                window_start=window_start,
                window_end=window_end,
                src_ip=src_ip,
                dst_ip_sample=dst_sample,
                packet_count=pkt_count,
                byte_count=byte_count,
                unique_dst_ips=max(len(dst_ips), 1),
                unique_dst_ports=max(len(dst_ports), 1),
                syn_ack_ratio=syn_ack_ratio,
                avg_packet_size=avg_pkt_size,
                dns_query_count=len(dns_queries),
                max_dns_entropy=max_ent,
                high_entropy_dns_count=high_ent_dns_count,
            )
        )
    return windows


_ML_PAIR_CACHE: dict[tuple[str, int, str, int], tuple[_Any, _Any]] = {}


def _load_ml_pair(model_file: _Path, scaler_file: _Path) -> tuple[_Any, _Any]:
    """Carga y cachea (IsolationForest, StandardScaler) invalidando por mtime."""
    import joblib

    key = (
        str(model_file.resolve()),
        model_file.stat().st_mtime_ns,
        str(scaler_file.resolve()),
        scaler_file.stat().st_mtime_ns,
    )
    if key not in _ML_PAIR_CACHE:
        _ML_PAIR_CACHE.clear()
        _ML_PAIR_CACHE[key] = (joblib.load(model_file), joblib.load(scaler_file))
    return _ML_PAIR_CACHE[key]


def _score_window_ml(
    window: _FlowWindow,
    model_path: str = "data/models/isolation_forest.joblib",
    scaler_path: str | None = None,
) -> float:
    """Evalúa score de anomalía con IsolationForest + StandardScaler (paridad con AnomalyDetector)."""
    mfile = _Path(model_path)
    sfile = _Path(scaler_path) if scaler_path else mfile.with_name("scaler.joblib")
    if mfile.is_file() and sfile.is_file():
        try:
            import numpy as np

            clf, scaler = _load_ml_pair(mfile, sfile)
            feats = window.to_feature_dict()
            vec = np.asarray(
                [[
                    feats["packet_count"],
                    feats["byte_count"],
                    feats["unique_dst_ips"],
                    feats["unique_dst_ports"],
                    feats["syn_ack_ratio"],
                    feats["avg_packet_size"],
                    feats["dns_query_count"],
                    feats["max_dns_entropy"],
                ]],
                dtype=np.float64,
            )
            vec_scaled = scaler.transform(vec)
            return float(clf.decision_function(vec_scaled)[0])
        except Exception:
            pass

    if window.unique_dst_ports >= 20 or window.max_dns_entropy >= 3.6 or window.packet_count >= 250:
        return -0.25
    return 0.12


def process_packet_batch(
    packets: list[dict[str, _Any]],
    db_path: str = "data/soc.db",
    window_start: str | None = None,
    window_end: str | None = None,
    anomaly_threshold: float = -0.05,
    local_subnet: str | None = None,
    model_path: str = "data/models/isolation_forest.joblib",
    scaler_path: str | None = None,
) -> dict[str, _Any]:
    """Procesa un lote de paquetes de 10s, detecta anomalías, enriquece CTI y persiste en SQLite."""
    from src.db.database import ensure_schema

    ensure_schema(db_path)
    now_iso = _dt.now(_tz.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    w_start = window_start or now_iso
    w_end = window_end or now_iso

    windows = aggregate_packets_to_windows(packets, w_start, w_end, local_subnet=local_subnet)
    alerts_created = 0
    critical_notified = 0

    with _sqlite3.connect(db_path) as conn:
        cols = {row[1] for row in conn.execute("PRAGMA table_info(alerts)").fetchall()}
        for win in windows:
            matches = _evaluate_rules(win)
            raw_ml = _score_window_ml(win, model_path=model_path, scaler_path=scaler_path)
            hybrid_score = _combine_hybrid_score(raw_ml, matches)
            cti_src = _enrich_ip(win.src_ip, db_path=db_path, allow_external_lookup=False)
            cti_dst = _enrich_ip(win.dst_ip_sample, db_path=db_path, allow_external_lookup=False)
            cti_hit = cti_src if cti_src.get("malicious") else (cti_dst if cti_dst.get("malicious") else None)

            if hybrid_score <= anomaly_threshold or matches or cti_hit:
                feats = dict(win.to_feature_dict())
                feats["matched_rules"] = [m.to_dict() for m in matches]
                if cti_hit:
                    feats["cti_hit"] = cti_hit

                sev = "CRITICAL" if (cti_hit or hybrid_score <= -0.35) else ("HIGH" if matches else "MEDIUM")
                mitre = (
                    matches[0].mitre_technique
                    if matches
                    else ("T1071 - C2 Known Malicious IP" if cti_hit else "T1046 - Network Anomaly")
                )
                summary = (
                    f"[LIVE SENSOR] {win.src_ip} -> {win.dst_ip_sample} | "
                    f"pkts={win.packet_count}, ports={win.unique_dst_ports}, dns_ent={win.max_dns_entropy}"
                )
                if cti_hit:
                    summary = f"[CTI HIT: {cti_hit['source']} | Score {cti_hit['confidence_score']}/100] {summary}"

                payload: dict[str, _Any] = {
                    "created_at": now_iso,
                    "timestamp": w_end,
                    "window_start": w_start,
                    "window_end": w_end,
                    "src_ip": win.src_ip,
                    "dst_ip_sample": win.dst_ip_sample,
                    "anomaly_score": round(hybrid_score, 4),
                    "features_json": _json.dumps(feats),
                    "status": "NEW",
                    "severity": sev,
                    "mitre_technique": mitre,
                    "agent_summary": summary,
                }
                valid_payload = {k: v for k, v in payload.items() if k in cols}
                sql_cols = ", ".join(valid_payload.keys())
                sql_vals = ", ".join("?" for _ in valid_payload)
                conn.execute(f"INSERT INTO alerts ({sql_cols}) VALUES ({sql_vals})", tuple(valid_payload.values()))
                alerts_created += 1

                if sev == "CRITICAL":
                    notif = _send_webhook_alert(
                        title="Amenaza Crítica Detectada por Sensor en Vivo",
                        message=summary,
                        severity="CRITICAL",
                        src_ip=win.src_ip,
                        mitre_technique=mitre,
                        db_path=db_path,
                    )
                    if notif.get("sent"):
                        critical_notified += 1

        conn.commit()

    return {
        "windows_evaluated": len(windows),
        "alerts_created": alerts_created,
        "critical_notified": critical_notified,
    }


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

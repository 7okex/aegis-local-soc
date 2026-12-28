"""Benchmark reproducible del pipeline de detección (ML puro vs híbrido y regresión FP/TP)."""

from __future__ import annotations

import argparse
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import numpy as np

from scripts.purple_team_sim import _build_four_phase_packets
from src.db.models import FlowWindow
from src.ml.detector import AnomalyDetector
from src.ml.rules_engine import combine_hybrid_score, evaluate_rules
from src.ml.trainer import load_settings
from src.sensor.feature_extractor import extract_flow_windows
from src.sensor.pcap_reader import read_pcap

DEMO_ATTACKER_IPS: frozenset[str] = frozenset({"192.168.1.99", "192.168.1.77"})


@dataclass(frozen=True)
class CaseRecord:
    suite: str
    label: str
    is_attack: bool
    window: FlowWindow


def _synthetic_edge_cases() -> list[CaseRecord]:
    """Casos sintéticos alineados con RULE-001..RULE-005 y filtros anti-FP."""
    base = dict(
        window_start="2026-12-28T00:00:00Z",
        window_end="2026-12-28T00:00:10Z",
        src_ip="192.168.0.50",
        dst_ip_sample="203.0.113.10",
    )
    return [
        CaseRecord(
            suite="synthetic",
            label="fp_repeated_alb_dns_1_unique",
            is_attack=False,
            window=FlowWindow(
                **base,
                packet_count=30,
                byte_count=3300,
                unique_dst_ips=1,
                unique_dst_ports=1,
                syn_ack_ratio=0.0,
                avg_packet_size=110.0,
                dns_query_count=12,
                max_dns_entropy=4.15,
                high_entropy_dns_count=1,
            ),
        ),
        CaseRecord(
            suite="synthetic",
            label="fp_multi_cdn_browsing_burst",
            is_attack=False,
            window=FlowWindow(
                **base,
                packet_count=450,
                byte_count=320_000,
                unique_dst_ips=5,
                unique_dst_ports=2,
                syn_ack_ratio=0.10,
                avg_packet_size=711.0,
                dns_query_count=8,
                max_dns_entropy=2.90,
                high_entropy_dns_count=0,
            ),
        ),
        CaseRecord(
            suite="synthetic",
            label="fp_download_ack_stream",
            is_attack=False,
            window=FlowWindow(
                **base,
                packet_count=600,
                byte_count=39_600,
                unique_dst_ips=1,
                unique_dst_ports=1,
                syn_ack_ratio=0.0,
                avg_packet_size=66.0,
                dns_query_count=0,
                max_dns_entropy=0.0,
                high_entropy_dns_count=0,
            ),
        ),
        CaseRecord(
            suite="synthetic",
            label="tp_rule001_syn_scan",
            is_attack=True,
            window=FlowWindow(
                **base,
                packet_count=100,
                byte_count=6000,
                unique_dst_ips=1,
                unique_dst_ports=50,
                syn_ack_ratio=50.0,
                avg_packet_size=60.0,
                dns_query_count=0,
                max_dns_entropy=0.0,
                high_entropy_dns_count=0,
            ),
        ),
        CaseRecord(
            suite="synthetic",
            label="tp_rule002_ssh_bruteforce",
            is_attack=True,
            window=FlowWindow(
                **base,
                packet_count=65,
                byte_count=4810,
                unique_dst_ips=1,
                unique_dst_ports=1,
                syn_ack_ratio=65.0,
                avg_packet_size=74.0,
                dns_query_count=0,
                max_dns_entropy=0.0,
                high_entropy_dns_count=0,
            ),
        ),
        CaseRecord(
            suite="synthetic",
            label="tp_rule003_dns_tunneling",
            is_attack=True,
            window=FlowWindow(
                **base,
                packet_count=25,
                byte_count=2750,
                unique_dst_ips=1,
                unique_dst_ports=1,
                syn_ack_ratio=0.0,
                avg_packet_size=110.0,
                dns_query_count=25,
                max_dns_entropy=4.38,
                high_entropy_dns_count=25,
            ),
        ),
        CaseRecord(
            suite="synthetic",
            label="tp_rule004_exfiltration",
            is_attack=True,
            window=FlowWindow(
                **base,
                packet_count=400,
                byte_count=560_000,
                unique_dst_ips=1,
                unique_dst_ports=1,
                syn_ack_ratio=0.0,
                avg_packet_size=1400.0,
                dns_query_count=0,
                max_dns_entropy=0.0,
                high_entropy_dns_count=0,
            ),
        ),
        CaseRecord(
            suite="synthetic",
            label="tp_rule005_massive_ack_flood",
            is_attack=True,
            window=FlowWindow(
                **base,
                packet_count=2000,
                byte_count=120_000,
                unique_dst_ips=1,
                unique_dst_ports=1,
                syn_ack_ratio=0.0,
                avg_packet_size=60.0,
                dns_query_count=0,
                max_dns_entropy=0.0,
                high_entropy_dns_count=0,
            ),
        ),
        CaseRecord(
            suite="synthetic",
            label="tp_rule005_syn_flood",
            is_attack=True,
            window=FlowWindow(
                **base,
                packet_count=400,
                byte_count=24_000,
                unique_dst_ips=1,
                unique_dst_ports=1,
                syn_ack_ratio=15.0,
                avg_packet_size=60.0,
                dns_query_count=0,
                max_dns_entropy=0.0,
                high_entropy_dns_count=0,
            ),
        ),
    ]


def _score_with_bak(
    windows: list[FlowWindow],
    bak_model: Any,
    bak_scaler: Any,
) -> list[float]:
    if not windows:
        return []
    cols = list(windows[0].to_feature_dict().keys())
    matrix = np.array(
        [[float(w.to_feature_dict()[c]) for c in cols] for w in windows],
        dtype=np.float64,
    )
    return [float(s) for s in bak_model.decision_function(bak_scaler.transform(matrix))]


def _compute_metrics(pairs: list[tuple[bool, bool]]) -> dict[str, Any]:
    tp = sum(1 for y, p in pairs if y and p)
    fp = sum(1 for y, p in pairs if not y and p)
    tn = sum(1 for y, p in pairs if not y and not p)
    fn = sum(1 for y, p in pairs if y and not p)
    recall = tp / (tp + fn) if (tp + fn) else None
    fpr = fp / (fp + tn) if (fp + tn) else None
    precision = tp / (tp + fp) if (tp + fp) else None
    f1 = (
        2.0 * precision * recall / (precision + recall)
        if precision is not None and recall is not None and (precision + recall) > 0
        else None
    )
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "recall": recall,
        "fpr": fpr,
        "precision": precision,
        "f1": f1,
    }


def _fmt_pct(val: float | None) -> str:
    return "n/a" if val is None else f"{val * 100:5.1f}%"


def _print_metrics_table(title: str, rows: list[tuple[str, dict[str, Any]]]) -> None:
    print(f"\n=== {title} ===")
    print(f"{'Evaluador':<20} {'TP':>3} {'FP':>3} {'TN':>3} {'FN':>3} | {'Recall':>6} {'FPR':>6} {'Prec':>6} {'F1':>6}")
    print("-" * 74)
    for name, m in rows:
        print(
            f"{name:<20} {m['tp']:>3} {m['fp']:>3} {m['tn']:>3} {m['fn']:>3} | "
            f"{_fmt_pct(m['recall']):>6} {_fmt_pct(m['fpr']):>6} "
            f"{_fmt_pct(m['precision']):>6} {_fmt_pct(m['f1']):>6}"
        )


def _evaluate_cases(
    cases: list[CaseRecord],
    detector: AnomalyDetector,
    threshold: float,
    bak_model: Any | None,
    bak_scaler: Any | None,
) -> tuple[list[dict[str, Any]], dict[str, float]]:
    windows = [c.window for c in cases]

    t0 = time.perf_counter()
    active_scores = [float(s) for _, s in detector.score_windows(windows)]
    active_ms = (time.perf_counter() - t0) * 1000.0

    bak_scores: list[float | None] = [None] * len(windows)
    bak_ms = 0.0
    if bak_model is not None and bak_scaler is not None:
        t1 = time.perf_counter()
        bak_scores = _score_with_bak(windows, bak_model, bak_scaler)
        bak_ms = (time.perf_counter() - t1) * 1000.0

    t2 = time.perf_counter()
    rules_list = [evaluate_rules(w) for w in windows]
    rules_ms = (time.perf_counter() - t2) * 1000.0

    rows: list[dict[str, Any]] = []
    for case, s_act, s_bak, rules in zip(cases, active_scores, bak_scores, rules_list):
        hyb_act = combine_hybrid_score(s_act, rules)
        row: dict[str, Any] = {
            "suite": case.suite,
            "label": case.label,
            "is_attack": case.is_attack,
            "ml_active": s_act,
            "pred_ml_active": s_act < threshold,
            "hyb_active": hyb_act,
            "pred_hyb_active": (hyb_act < threshold) or bool(rules),
            "rules": [r.rule_id for r in rules],
            "ml_bak": s_bak,
            "pred_ml_bak": (s_bak < threshold) if s_bak is not None else None,
            "hyb_bak": combine_hybrid_score(s_bak, rules) if s_bak is not None else None,
            "pred_hyb_bak": (
                (combine_hybrid_score(s_bak, rules) < threshold) or bool(rules)
                if s_bak is not None
                else None
            ),
        }
        rows.append(row)

    timings = {
        "windows": float(len(windows)),
        "active_ml_ms": active_ms,
        "bak_ml_ms": bak_ms,
        "rules_ms": rules_ms,
    }
    return rows, timings


def _audit_unlabeled_pcap(
    pcap_path: Path,
    local_subnet: str | None,
    detector: AnomalyDetector,
    threshold: float,
    bak_model: Any | None,
    bak_scaler: Any | None,
) -> dict[str, Any]:
    pkts = read_pcap(str(pcap_path))
    windows = extract_flow_windows(pkts, window_seconds=10, local_subnet=local_subnet)
    active_scores = [float(s) for _, s in detector.score_windows(windows)]
    bak_scores = (
        _score_with_bak(windows, bak_model, bak_scaler)
        if bak_model is not None and bak_scaler is not None
        else [None] * len(windows)
    )
    rules_list = [evaluate_rules(w) for w in windows]

    ml_act_hits = sum(1 for s in active_scores if s < threshold)
    hyb_act_hits = sum(
        1 for s, r in zip(active_scores, rules_list) if combine_hybrid_score(s, r) < threshold or bool(r)
    )
    ml_bak_hits = (
        sum(1 for s in bak_scores if s is not None and s < threshold)
        if bak_model is not None
        else None
    )
    hyb_bak_hits = (
        sum(
            1
            for s, r in zip(bak_scores, rules_list)
            if s is not None and (combine_hybrid_score(s, r) < threshold or bool(r))
        )
        if bak_model is not None
        else None
    )

    print(f"\n=== AUDITORIA PCAP REAL (asumiendo trafico benigno): {pcap_path} ===")
    print(f"Ventanas analizadas: {len(windows)} (paquetes leidos: {len(pkts)})")
    print(f"  ML activo < {threshold:.2f}:   {ml_act_hits}/{len(windows)}")
    print(f"  Hibrido activo:        {hyb_act_hits}/{len(windows)}")
    if ml_bak_hits is not None and hyb_bak_hits is not None:
        print(f"  ML .bak < {threshold:.2f}:     {ml_bak_hits}/{len(windows)}")
        print(f"  Hibrido .bak:          {hyb_bak_hits}/{len(windows)}")

    return {
        "pcap": str(pcap_path),
        "packets": len(pkts),
        "windows": len(windows),
        "ml_active_flags": ml_act_hits,
        "hyb_active_flags": hyb_act_hits,
        "ml_bak_flags": ml_bak_hits,
        "hyb_bak_flags": hyb_bak_hits,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark reproducible de Aegis SOC (ML vs hibrido).")
    parser.add_argument("--config", default="config/settings.yaml")
    parser.add_argument("--pcap", default="data/sample_pcaps/demo_mixed.pcap")
    parser.add_argument("--audit-pcap", default=None, help="PCAP real opcional para medir FP.")
    parser.add_argument("--bak-model", default="data/models/isolation_forest.joblib.bak")
    parser.add_argument("--bak-scaler", default="data/models/scaler.joblib.bak")
    parser.add_argument("--threshold", type=float, default=None)
    parser.add_argument("--json-out", default=None)
    args = parser.parse_args()

    cfg = load_settings(args.config)
    local_subnet = str(cfg.get("network", {}).get("local_subnet", "")).strip() or None
    detector = AnomalyDetector(args.config)
    default_thr = float(
        getattr(
            detector,
            "threshold",
            cfg.get("model", {}).get(
                "anomaly_threshold",
                cfg.get("ml", {}).get("anomaly_threshold", -0.05),
            ),
        )
    )
    threshold = default_thr if args.threshold is None else float(args.threshold)

    bak_model = bak_scaler = None
    if Path(args.bak_model).is_file() and Path(args.bak_scaler).is_file():
        bak_model = joblib.load(args.bak_model)
        bak_scaler = joblib.load(args.bak_scaler)

    # 1. Extraer demo_mixed.pcap
    t_fe = time.perf_counter()
    demo_pkts = read_pcap(args.pcap)
    demo_windows = extract_flow_windows(demo_pkts, window_seconds=10, local_subnet=local_subnet)
    demo_fe_ms = (time.perf_counter() - t_fe) * 1000.0

    cases: list[CaseRecord] = [
        CaseRecord(
            suite="demo_mixed",
            label=f"{w.src_ip} (pkts={w.packet_count}, dns_ent={w.max_dns_entropy:.2f})",
            is_attack=w.src_ip in DEMO_ATTACKER_IPS,
            window=w,
        )
        for w in demo_windows
    ]

    # 2. Purple Team (4 fases)
    pt_pkts = _build_four_phase_packets(attacker_ip="192.168.1.214", target_ip="192.168.1.10")
    pt_windows = extract_flow_windows(pt_pkts, window_seconds=10)
    for idx, w in enumerate(pt_windows, 1):
        cases.append(
            CaseRecord(
                suite="purple_team",
                label=f"fase_{idx} (pkts={w.packet_count}, ports={w.unique_dst_ports}, dns_ent={w.max_dns_entropy:.2f})",
                is_attack=True,
                window=w,
            )
        )

    # 3. Casos sinteticos FP/TP
    cases.extend(_synthetic_edge_cases())

    rows, timings = _evaluate_cases(cases, detector, threshold, bak_model, bak_scaler)

    print(f"Threshold: {threshold:+.4f} | local_subnet: {local_subnet or 'None'} | .bak cargado: {bak_model is not None}")
    print("\n=== DETALLE POR CASO ===")
    for r in rows:
        truth = "ATK" if r["is_attack"] else "BEN"
        bak_str = f" | bak={r['ml_bak']:+.4f}" if r["ml_bak"] is not None else ""
        print(
            f"[{r['suite']:<11}] {truth} | {r['label']:<42} | "
            f"act={r['ml_active']:+.4f}{bak_str} | hyb_act={r['hyb_active']:+.4f} "
            f"rules={r['rules']}"
        )

    summary_rows: list[tuple[str, dict[str, Any]]] = [
        ("ML puro (activo)", _compute_metrics([(r["is_attack"], r["pred_ml_active"]) for r in rows])),
        ("Hibrido (activo)", _compute_metrics([(r["is_attack"], r["pred_hyb_active"]) for r in rows])),
    ]
    if bak_model is not None:
        summary_rows.insert(
            1,
            ("ML puro (.bak)", _compute_metrics([(r["is_attack"], bool(r["pred_ml_bak"])) for r in rows])),
        )
        summary_rows.append(
            ("Hibrido (.bak)", _compute_metrics([(r["is_attack"], bool(r["pred_hyb_bak"])) for r in rows])),
        )
    _print_metrics_table(f"METRICAS GLOBALES ({len(rows)} ventanas etiquetadas)", summary_rows)

    print("\n=== LATENCIA ===")
    print(f"  demo_mixed.pcap lectura + ventanas ({len(demo_windows)} w): {demo_fe_ms:.2f} ms")
    print(f"  ML activo ({len(rows)} w): {timings['active_ml_ms']:.2f} ms ({timings['active_ml_ms'] / max(len(rows), 1):.3f} ms/w)")
    if bak_model is not None:
        print(f"  ML .bak   ({len(rows)} w): {timings['bak_ml_ms']:.2f} ms ({timings['bak_ml_ms'] / max(len(rows), 1):.3f} ms/w)")
    print(f"  Reglas    ({len(rows)} w): {timings['rules_ms']:.2f} ms ({timings['rules_ms'] / max(len(rows), 1):.3f} ms/w)")

    audit_summary = None
    if args.audit_pcap:
        audit_summary = _audit_unlabeled_pcap(
            Path(args.audit_pcap),
            local_subnet,
            detector,
            threshold,
            bak_model,
            bak_scaler,
        )

    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "threshold": threshold,
            "local_subnet": local_subnet,
            "timings_ms": {**timings, "demo_feature_extract_ms": demo_fe_ms},
            "metrics": {name: m for name, m in summary_rows},
            "cases": rows,
            "audit_pcap": audit_summary,
        }
        out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"\n[OK] Reporte JSON guardado en {out_path}")


if __name__ == "__main__":
    main()

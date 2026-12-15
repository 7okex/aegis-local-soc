"""Tests unitarios de la Etapa 6: Dual LLM (Ollama/vLLM/API), Reglas MITRE, Worker y Threat Hunter."""

from __future__ import annotations

import asyncio
import json

import pytest
from pydantic_ai.models.test import TestModel

from src.agents.autonomous_worker import process_pending_alerts
from src.agents.hunter_agent import HuntingReport, hunter_agent, run_threat_hunt
from src.agents.llm_provider import get_llm_model
from src.agents.tools import SOCDependencies
from src.db.database import fetch_alerts, fetch_proposed_actions, init_db, insert_alert
from src.db.models import AlertRecord, FlowWindow
from src.ml.rules_engine import combine_hybrid_score, evaluate_rules


def test_llm_provider_supports_ollama_vllm_and_enterprise(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verifica conmutación limpia entre Ollama local, vLLM y API empresarial (GLM/OpenAI)."""
    monkeypatch.setenv("SOC_LLM_PROVIDER", "ollama")
    m_ollama = get_llm_model()
    assert m_ollama.model_name == "qwen2.5:7b"

    monkeypatch.setenv("SOC_LLM_PROVIDER", "vllm")
    monkeypatch.setenv("SOC_VLLM_MODEL", "Qwen/Qwen2.5-7B-Instruct")
    m_vllm = get_llm_model()
    assert m_vllm.model_name == "Qwen/Qwen2.5-7B-Instruct"

    monkeypatch.setenv("SOC_LLM_PROVIDER", "enterprise_api")
    monkeypatch.delenv("SOC_LLM_API_KEY", raising=False)
    with pytest.raises(RuntimeError):
        get_llm_model()

    monkeypatch.setenv("SOC_LLM_API_KEY", "test-secret-key")
    monkeypatch.setenv("SOC_ENTERPRISE_MODEL", "glm-4.6")
    m_ent = get_llm_model()
    assert m_ent.model_name == "glm-4.6"


def test_rules_engine_all_five_mitre_rules() -> None:
    """Comprueba las 5 reglas deterministas MITRE ATT&CK y el score híbrido."""
    base = FlowWindow(
        window_start="2026-12-15T12:00:00Z",
        window_end="2026-12-15T12:00:10Z",
        src_ip="10.10.10.50",
        dst_ip_sample="10.10.10.10",
        packet_count=50,
        byte_count=3000,
        unique_dst_ips=1,
        unique_dst_ports=35,
        syn_ack_ratio=20.0,
        avg_packet_size=60.0,
        dns_query_count=0,
        max_dns_entropy=0.0,
    )
    assert any(r.rule_id == "RULE-001" for r in evaluate_rules(base))

    r2 = base.model_copy(update={"unique_dst_ports": 2, "syn_ack_ratio": 1.0, "packet_count": 30})
    assert any(r.rule_id == "RULE-002" for r in evaluate_rules(r2))

    r3 = base.model_copy(
        update={
            "unique_dst_ports": 1,
            "syn_ack_ratio": 0.0,
            "dns_query_count": 12,
            "max_dns_entropy": 4.1,
        }
    )
    assert any(r.rule_id == "RULE-003" for r in evaluate_rules(r3))

    r4 = base.model_copy(
        update={
            "unique_dst_ports": 1,
            "syn_ack_ratio": 0.1,
            "byte_count": 800_000,
            "avg_packet_size": 1200.0,
        }
    )
    assert any(r.rule_id == "RULE-004" for r in evaluate_rules(r4))

    r5 = base.model_copy(update={"packet_count": 350})
    matches_r5 = evaluate_rules(r5)
    assert any(r.rule_id == "RULE-005" for r in matches_r5)
    assert combine_hybrid_score(-0.01, matches_r5) <= -0.16


def test_autonomous_worker_and_hunter_agent(tmp_path) -> None:
    """Valida el ciclo completo: Alerta NEW -> Worker Autónomo -> Propuesta PENDING -> Threat Hunter."""
    db_file = str(tmp_path / "stage6.db")
    init_db(db_file)

    flow = FlowWindow(
        window_start="2026-12-15T12:00:00Z",
        window_end="2026-12-15T12:00:10Z",
        src_ip="192.168.0.214",
        dst_ip_sample="192.168.0.30",
        packet_count=90,
        byte_count=5400,
        unique_dst_ips=1,
        unique_dst_ports=70,
        syn_ack_ratio=45.0,
        avg_packet_size=60.0,
        dns_query_count=0,
        max_dns_entropy=0.0,
    )
    matches = evaluate_rules(flow)
    feats = dict(flow.to_feature_dict())
    feats["matched_rules"] = [m.to_dict() for m in matches]

    insert_alert(
        AlertRecord(
            timestamp=flow.window_end,
            src_ip=flow.src_ip,
            dst_ip_sample=flow.dst_ip_sample,
            anomaly_score=combine_hybrid_score(-0.12, matches),
            features_json=json.dumps(feats),
            status="NEW",
        ),
        db_path=db_file,
    )

    deps = SOCDependencies(
        db_path=db_file,
        known_devices_path="config/known_devices.json",
        whitelist_ips=("127.0.0.1", "192.168.0.1"),
    )

    processed = asyncio.run(process_pending_alerts(deps=deps, use_llm=False))
    assert processed == 1

    triaged = fetch_alerts(db_path=db_file, status="TRIAGED")
    assert len(triaged) == 1
    assert triaged[0]["mitre_technique"] == "T1046 - Network Service Discovery"

    actions = fetch_proposed_actions(db_path=db_file, approval_status="PENDING")
    assert len(actions) == 1
    assert actions[0]["target_ip"] == "192.168.0.214"

    # Validar Threat Hunter con TestModel de PydanticAI
    with hunter_agent.override(model=TestModel()):
        report = asyncio.run(run_threat_hunt("192.168.0.214", deps=deps, use_llm=True))
        assert isinstance(report, HuntingReport)
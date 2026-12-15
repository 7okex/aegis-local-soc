"""Tests unitarios de la Etapa 7: Simulador Purple Team y Generador de Informes ENS."""

from __future__ import annotations

import pytest

from scripts.export_incident_report import export_report_to_file
from scripts.purple_team_sim import run_live_lab_probe, run_purple_team_replay
from src.db.database import fetch_alerts, fetch_proposed_actions


def test_purple_team_replay_full_killchain(tmp_path) -> None:
    """Valida que el replay inyecte las 4 fases MITRE y genere propuestas PENDING."""
    db_file = str(tmp_path / "purple.db")
    summary = run_purple_team_replay(
        db_path=db_file,
        attacker_ip="10.99.99.50",
        target_ip="10.99.99.10",
        auto_triage=True,
        use_llm=False,
    )

    assert summary["alerts_injected"] == 4
    assert summary["alerts_triaged"] == 4

    triaged = fetch_alerts(db_path=db_file, status="TRIAGED")
    assert len(triaged) == 4
    techniques = {a["mitre_technique"] for a in triaged}
    assert "T1046 - Network Service Discovery" in techniques
    assert "T1110 - Brute Force" in techniques
    assert "T1071.004 - Application Layer Protocol: DNS" in techniques
    assert "T1048 - Exfiltration Over Alternative Protocol" in techniques

    pending_actions = fetch_proposed_actions(db_path=db_file, approval_status="PENDING")
    assert len(pending_actions) == 4
    assert all(act["target_ip"] == "10.99.99.50" for act in pending_actions)


def test_purple_team_live_probe_requires_confirmation() -> None:
    """Verifica el guardarraíl que impide emitir tráfico real sin --confirm-lab."""
    with pytest.raises(PermissionError):
        run_live_lab_probe(target_ip="127.0.0.1", confirm_lab=False)


def test_export_incident_report_ens_compliance(tmp_path) -> None:
    """Comprueba la generación del informe Markdown ejecutivo conforme a ENS RD 311/2022."""
    db_file = str(tmp_path / "audit.db")
    reports_dir = str(tmp_path / "reports")

    run_purple_team_replay(
        db_path=db_file,
        attacker_ip="192.168.50.99",
        target_ip="192.168.50.10",
        auto_triage=True,
        use_llm=False,
    )

    report_path = export_report_to_file(db_path=db_file, output_dir=reports_dir)
    assert report_path.is_file()

    content = report_path.read_text(encoding="utf-8")
    assert "Esquema Nacional de Seguridad (ENS — RD 311/2022)" in content
    assert "192.168.50.99" in content
    assert "T1071.004 - Application Layer Protocol: DNS" in content
    assert "PENDING" in content
"""Tests E2E de la Etapa 8: Consola Táctica Multi-Cliente y Flujo Completo MSSP/ENS."""

from __future__ import annotations

from scripts.export_incident_report import export_report_to_file
from scripts.purple_team_sim import run_purple_team_replay
from src.db.database import fetch_proposed_actions
from src.ui.app import apply_human_decision, compute_soc_kpis


def test_end_to_end_mssp_lifecycle_and_dashboard_kpis(tmp_path) -> None:
    """Valida Purple Team -> Triaje -> KPIs UI -> Firma Humana -> Informe ENS."""
    db_file = str(tmp_path / "e2e_soc.db")
    reports_dir = str(tmp_path / "reports")

    # 1. Inyección de cadena de ataque de 4 fases y triaje autónomo Tier-1
    sim = run_purple_team_replay(
        db_path=db_file,
        attacker_ip="10.10.10.200",
        target_ip="10.10.10.10",
        auto_triage=True,
        use_llm=False,
    )
    assert sim["alerts_injected"] == 4
    assert sim["alerts_triaged"] == 4

    # 2. Verificación de KPIs iniciales de la consola Streamlit
    kpis_before = compute_soc_kpis(db_path=db_file)
    assert kpis_before["total_alerts"] == 4
    assert kpis_before["high_critical"] == 4
    assert kpis_before["automation_rate"] == 100.0
    assert kpis_before["pending_actions"] == 4

    # 3. Validación Human-in-the-Loop (aprobar 1 acción y rechazar 1 acción)
    pending = fetch_proposed_actions(db_path=db_file, approval_status="PENDING")
    assert len(pending) == 4

    res_approve = apply_human_decision(int(pending[0]["id"]), "APPROVED", db_path=db_file)
    res_reject = apply_human_decision(int(pending[1]["id"]), "REJECTED", db_path=db_file)
    assert "EXECUTED" in res_approve
    assert "REJECTED" in res_reject

    kpis_after = compute_soc_kpis(db_path=db_file)
    assert kpis_after["pending_actions"] == 2

    # 4. Exportación final de evidencia de auditoría ENS
    report_path = export_report_to_file(db_path=db_file, output_dir=reports_dir)
    assert report_path.is_file()
    report_text = report_path.read_text(encoding="utf-8")
    assert "10.10.10.200" in report_text
    assert "EXECUTED" in report_text
    assert "REJECTED" in report_text

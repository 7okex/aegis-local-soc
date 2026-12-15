"""Capa de persistencia SQLite (modo WAL) y modelos Pydantic v2."""

from src.db.database import (
    DEFAULT_DB_PATH,
    fetch_alerts,
    fetch_proposed_actions,
    get_connection,
    init_db,
    insert_alert,
    insert_proposed_action,
    update_action_approval,
    update_alert_triage,
)
from src.db.models import ActionProposal, AlertRecord, FlowWindow, TriageReport

__all__ = [
    "DEFAULT_DB_PATH",
    "ActionProposal",
    "AlertRecord",
    "FlowWindow",
    "TriageReport",
    "fetch_alerts",
    "fetch_proposed_actions",
    "get_connection",
    "init_db",
    "insert_alert",
    "insert_proposed_action",
    "update_action_approval",
    "update_alert_triage",
]

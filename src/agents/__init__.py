"""Capa multi-agente local basada en PydanticAI y Ollama."""

from __future__ import annotations

from typing import Any

from src.agents.llm_provider import (
    SOCDependencies,
    get_ollama_model,
    load_soc_dependencies,
)
from src.agents.tools import (
    get_ip_history,
    get_recent_alerts,
    lookup_local_device,
    propose_containment,
)

__all__ = [
    "SOCDependencies",
    "ask_assistant",
    "assistant_agent",
    "create_assistant_agent",
    "create_triage_agent",
    "generate_briefing",
    "get_ip_history",
    "get_ollama_model",
    "get_recent_alerts",
    "load_soc_dependencies",
    "lookup_local_device",
    "process_new_alerts",
    "propose_containment",
    "triage_agent",
    "triage_alert",
]

_LAZY_SUBMODULES: dict[str, tuple[str, str]] = {
    "create_triage_agent": ("src.agents.triage_agent", "create_triage_agent"),
    "process_new_alerts": ("src.agents.triage_agent", "process_new_alerts"),
    "triage_agent": ("src.agents.triage_agent", "triage_agent"),
    "triage_alert": ("src.agents.triage_agent", "triage_alert"),
    "ask_assistant": ("src.agents.assistant_agent", "ask_assistant"),
    "assistant_agent": ("src.agents.assistant_agent", "assistant_agent"),
    "create_assistant_agent": ("src.agents.assistant_agent", "create_assistant_agent"),
    "generate_briefing": ("src.agents.assistant_agent", "generate_briefing"),
}


def __getattr__(name: str) -> Any:
    """Importa de forma diferida los submódulos ejecutables para evitar RuntimeWarning en `python -m`."""
    if name in _LAZY_SUBMODULES:
        module_path, attr_name = _LAZY_SUBMODULES[name]
        module = __import__(module_path, fromlist=[attr_name])
        return getattr(module, attr_name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

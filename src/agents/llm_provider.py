"""Proveedor local de modelos LLM en Ollama y configuración de dependencias del SOC."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml
from pydantic_ai.models.ollama import OllamaModel
from pydantic_ai.providers.ollama import OllamaProvider
from pydantic_ai.settings import ModelSettings

DEFAULT_CONFIG_PATH = "config/settings.yaml"
DEFAULT_OLLAMA_BASE_URL = "http://127.0.0.1:11434/v1"
DEFAULT_OLLAMA_MODEL = "qwen2.5:7b"
DEFAULT_WHITELIST_IPS: tuple[str, ...] = ("127.0.0.1", "192.168.1.1", "8.8.8.8", "1.1.1.1")
_LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


@dataclass(frozen=True, slots=True)
class SOCDependencies:
    """Dependencias inyectadas en tiempo de ejecución a los agentes PydanticAI."""

    db_path: str = "data/soc.db"
    known_devices_path: str = "config/known_devices.json"
    whitelist_ips: tuple[str, ...] = DEFAULT_WHITELIST_IPS
    audit_enabled: bool = True


def load_soc_settings(config_path: str | Path = DEFAULT_CONFIG_PATH) -> dict[str, Any]:
    """Carga la configuración YAML del proyecto sin importar dependencias pesadas de ML."""
    path = Path(config_path)
    if not path.is_file():
        raise FileNotFoundError(f"Archivo de configuración no encontrado: '{path}'")
    with path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"El archivo '{path}' no contiene un diccionario YAML válido.")
    return data


def _validate_local_base_url(base_url: str) -> str:
    """Garantiza que la inferencia LLM apunte exclusivamente a un host local."""
    cleaned = base_url.strip().rstrip("/")
    parsed = urlparse(cleaned)
    hostname = (parsed.hostname or "").lower()
    if parsed.scheme not in {"http", "https"} or hostname not in _LOCAL_HOSTS:
        raise ValueError(
            f"URL de Ollama no permitida ('{base_url}'): solo se permite inferencia local "
            f"(127.0.0.1 / localhost)."
        )
    return cleaned


def load_soc_dependencies(config_path: str | Path = DEFAULT_CONFIG_PATH) -> SOCDependencies:
    """Construye SOCDependencies a partir de `config/settings.yaml`."""
    settings = load_soc_settings(config_path)
    db_cfg = settings.get("database", {})
    net_cfg = settings.get("network", {})
    comp_cfg = settings.get("compliance", {})

    raw_whitelist = net_cfg.get("whitelist_ips", list(DEFAULT_WHITELIST_IPS))
    whitelist = tuple(str(ip).strip() for ip in raw_whitelist if str(ip).strip())

    return SOCDependencies(
        db_path=str(db_cfg.get("db_path", "data/soc.db")),
        known_devices_path=str(db_cfg.get("known_devices_path", "config/known_devices.json")),
        whitelist_ips=whitelist or DEFAULT_WHITELIST_IPS,
        audit_enabled=bool(comp_cfg.get("audit_enabled", True)),
    )


def get_ollama_model(
    model_name: str | None = None,
    base_url: str | None = None,
    config_path: str | Path = DEFAULT_CONFIG_PATH,
    temperature: float = 0.1,
) -> OllamaModel:
    """Crea un OllamaModel de PydanticAI apuntando exclusivamente a Ollama local."""
    settings: dict[str, Any] = {}
    if Path(config_path).is_file():
        settings = load_soc_settings(config_path)

    ollama_cfg = settings.get("ollama", {})
    resolved_model = (model_name or str(ollama_cfg.get("model_name", DEFAULT_OLLAMA_MODEL))).strip()
    resolved_url = _validate_local_base_url(
        base_url or str(ollama_cfg.get("base_url", DEFAULT_OLLAMA_BASE_URL))
    )

    provider = OllamaProvider(base_url=resolved_url)
    return OllamaModel(
        model_name=resolved_model,
        provider=provider,
        settings=ModelSettings(temperature=temperature),
    )

def load_llm_settings(settings_path: str = "config/settings.yaml") -> dict:
    """Lee la sección `llm` desde config/settings.yaml si existe."""
    import yaml
    from pathlib import Path

    path = Path(settings_path)
    if not path.exists():
        return {}
    with path.open("r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    return data.get("llm", {})


def get_active_provider_name(settings_path: str = "config/settings.yaml") -> str:
    """Devuelve el motor activo: ollama | vllm | enterprise_api | heuristic."""
    import os

    cfg = load_llm_settings(settings_path)
    return os.getenv("SOC_LLM_PROVIDER", cfg.get("provider", "ollama")).strip().lower()


def get_llm_model(settings_path: str = "config/settings.yaml"):
    """Construye el modelo PydanticAI compatible para Ollama, vLLM o API empresarial."""
    import os
    from pydantic_ai.models.openai import OpenAIChatModel
    from pydantic_ai.providers.openai import OpenAIProvider

    cfg = load_llm_settings(settings_path)
    provider = get_active_provider_name(settings_path)

    if provider == "vllm":
        return OpenAIChatModel(
            model_name=os.getenv("SOC_VLLM_MODEL", cfg.get("vllm_model", "Qwen/Qwen2.5-7B-Instruct")),
            provider=OpenAIProvider(
                base_url=os.getenv("SOC_VLLM_BASE_URL", cfg.get("vllm_base_url", "http://127.0.0.1:8000/v1")),
                api_key=os.getenv("SOC_VLLM_API_KEY", "vllm-local-token"),
            ),
        )

    if provider == "enterprise_api":
        key_var = cfg.get("api_key_env_var", "SOC_LLM_API_KEY")
        api_key = os.getenv(key_var, "").strip()
        if not api_key:
            raise RuntimeError(f"Modo 'enterprise_api' activo pero falta la variable {key_var}.")
        return OpenAIChatModel(
            model_name=os.getenv("SOC_ENTERPRISE_MODEL", cfg.get("enterprise_model", "glm-4.6")),
            provider=OpenAIProvider(
                base_url=os.getenv("SOC_ENTERPRISE_BASE_URL", cfg.get("enterprise_base_url", "https://api.z.ai/api/paas/v4")),
                api_key=api_key,
            ),
        )

    return OpenAIChatModel(
        model_name=os.getenv("SOC_OLLAMA_MODEL", cfg.get("ollama_model", "qwen2.5:7b")),
        provider=OpenAIProvider(
            base_url=os.getenv("SOC_OLLAMA_BASE_URL", cfg.get("ollama_base_url", "http://127.0.0.1:11434/v1")),
            api_key="ollama-local",
        ),
    )
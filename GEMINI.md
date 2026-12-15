# GEMINI.md — Contexto Maestro de Ingeniería para Local Agentic SOC

Este archivo contiene las directivas técnicas obligatorias del proyecto **Local Agentic SOC** (Vol. 1: Arquitectura y Especificación Técnica; Vol. 2: Patrones de Implementación y Ejemplos). Cualquier agente de código (Gemini CLI / VS Code) debe cumplir estrictamente estas reglas al implementar las Etapas 2 a 5.

---

## 1. Reglas de Ejecución y Guardarraíles de Seguridad (Inquebrantables)

1. **Desarrollo Secuencial por Etapas:** Implementa únicamente los archivos de la etapa solicitada. No generes etapas futuras por adelantado ni modifiques el esquema de base de datos sin instrucción explícita.
2. **Cero Dependencias Cloud / APIs de Pago:** Prohibido importar o invocar SDKs externos (`openai`, `anthropic`, `google-genai`, etc.). Toda inferencia LLM debe ejecutarse exclusivamente en local contra Ollama (`http://127.0.0.1:11434/v1`).
3. **Human-in-the-Loop y Modo `SIMULATED` por Defecto:** Ningún agente ni herramienta puede ejecutar comandos destructivos o alterar reglas de firewall (`ufw` / `nftables`) de forma autónoma. Toda mitigación debe registrarse en `proposed_actions` con `approval_status='PENDING'`, y `src/enforcement/firewall.py` debe operar en `mode="SIMULATED"` salvo autorización explícita en interfaz.
4. **Protección de Infraestructura Crítica:** Nunca proponer ni ejecutar bloqueos sobre `127.0.0.1`, el gateway (`192.168.1.1`), servidores DNS configurados en `whitelist_ips` o dispositivos marcados con `"trusted": true` en `config/known_devices.json`.
5. **SQLite Seguro en Modo WAL:** Toda operación de base de datos debe reutilizar `src.db.database.get_connection` (`PRAGMA journal_mode=WAL;`, `PRAGMA foreign_keys=ON;`, `PRAGMA busy_timeout=5000;`) y emplear exclusivamente consultas SQL parametrizadas (`?`).

---

## 2. Arquitectura Híbrida en Dos Etapas

- **Etapa 1 — Filtrado Estadístico Determinista (0 Tokens LLM):**
  - Ingesta tráfico desde `.pcap` (`scapy==2.8.0`) o interfaz en vivo (`tshark -T fields`).
  - Agrupa paquetes en ventanas deslizantes de **10 segundos por `src_ip`** y calcula un vector de **8 características numéricas**.
  - `IsolationForest(contamination=0.05, random_state=42)` evalúa cada ventana en milisegundos; si `decision_function` cae por debajo del umbral (`anomaly_threshold: -0.05`), inserta una alerta en `alerts` con `status='NEW'`.
- **Etapa 2 — Razonamiento y Respuesta Agéntica (Ollama Local):**
  - El **Agente de Triaje** (`triage_agent`) procesa alertas `NEW`, consulta inventario local e historial de IP mediante herramientas tipadas, asigna severidad (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) y técnica **MITRE ATT&CK**, y crea una propuesta `PENDING` en `proposed_actions`.
  - El **Agente Asistente SOC** (`assistant_agent`) ofrece un briefing proactivo al abrir Streamlit y responde consultas del operador en español basándose exclusivamente en registros reales de SQLite.

---

## 3. Stack Tecnológico y Versiones Fijadas

- **Runtime:** Python `>=3.12` gestionado con `uv` (`pyproject.toml`).
- **Captura de Red:** `scapy==2.8.0` (offline `.pcap`) + `tshark` / Wireshark 4.x (captura en vivo).
- **Machine Learning:** `scikit-learn==1.10.0` (`IsolationForest` + `StandardScaler` serializados con `joblib`), `pandas>=2.2.0,<3.0.0`, `numpy>=2.0.0,<3.0.0`.
- **Inferencia LLM Local:** Ollama (`http://127.0.0.1:11434/v1`), SDK `ollama>=0.6.0`, modelo principal `qwen2.5:7b` (fallback ligero: `qwen2.5:3b`).
- **Orquestación Agéntica:** `pydantic-ai>=2.81.0` (`Agent`, `RunContext`, `OllamaModel`, `OllamaProvider`) + `pydantic>=2.7.0`.
- **Persistencia:** `sqlite3` (StdLib Python 3.12+, SQLite 3.45+) en modo WAL (`data/soc.db`).
- **Interfaz Visual:** `streamlit>=1.68.0`.

---

## 4. Ingeniería de Características (8 Features por Ventana de 10s y `src_ip`)

Definidas en `src/db/models.py` (`FlowWindow`) y calculadas en `src/sensor/feature_extractor.py`:

1. `packet_count` (`int`): Total de paquetes emitidos por `src_ip` en la ventana de 10s.
2. `byte_count` (`int`): Suma total de bytes transmitidos.
3. `unique_dst_ips` (`int`): Número de IPs destino distintas contactadas.
4. `unique_dst_ports` (`int`): Número de puertos destino distintos contactados (indicador primario de escaneo de puertos `T1046`).
5. `syn_ack_ratio` (`float`): `(paquetes TCP SYN) / (paquetes TCP ACK + 1)`. Valores `> 5` con `unique_dst_ports > 30` revelan escaneos *TCP SYN Stealth* (`T1046`).
6. `avg_packet_size` (`float`): Tamaño medio de paquete en bytes (`byte_count / packet_count`).
7. `dns_query_count` (`int`): Cantidad de peticiones DNS (UDP/TCP puerto 53) en la ventana.
8. `max_dns_entropy` (`float`): Entropía de Shannon máxima del subdominio izquierdo (`domain.split(".")[0]`). Valores `> 3.8` detectan DGA o *DNS Tunneling* (`T1071.004`).

---

## 5. Esquema SQLite (`data/soc.db`, Modo WAL)

Implementado en `src/db/database.py`:

- **Tabla `alerts`:**
  - `id INTEGER PRIMARY KEY AUTOINCREMENT`
  - `timestamp TEXT NOT NULL` (ISO-8601 UTC)
  - `src_ip TEXT NOT NULL`
  - `dst_ip_sample TEXT`
  - `anomaly_score REAL NOT NULL`
  - `features_json TEXT NOT NULL`
  - `status TEXT NOT NULL DEFAULT 'NEW'` (`'NEW' | 'TRIAGED' | 'RESOLVED' | 'FALSE_POSITIVE'`)
  - `severity TEXT` (`'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'`)
  - `mitre_technique TEXT` (ej. `'T1046 - Network Service Discovery'`)
  - `agent_summary TEXT`

- **Tabla `proposed_actions`:**
  - `id INTEGER PRIMARY KEY AUTOINCREMENT`
  - `alert_id INTEGER NOT NULL REFERENCES alerts(id)`
  - `created_at TEXT NOT NULL`
  - `action_type TEXT NOT NULL` (`'BLOCK_IP' | 'RATE_LIMIT' | 'MONITOR_ONLY'`)
  - `target_ip TEXT NOT NULL`
  - `command_preview TEXT NOT NULL` (ej. `'sudo ufw deny from 192.168.1.99 to any'`)
  - `rationale TEXT NOT NULL`
  - `approval_status TEXT DEFAULT 'PENDING'` (`'PENDING' | 'APPROVED' | 'REJECTED' | 'EXECUTED'`)
  - `executed_at TEXT`

---

## 6. Contratos PydanticAI v2.81+ y Herramientas (`src/agents/`)

- **Conexión Local (`src/agents/llm_provider.py`):**
  ```python
  from pydantic_ai.models.ollama import OllamaModel
  from pydantic_ai.providers.ollama import OllamaProvider

  model = OllamaModel(
      model_name="qwen2.5:7b",
      provider=OllamaProvider(base_url="http://127.0.0.1:11434/v1"),
  )
  ```
- **Inyección de Dependencias (`SOCDependencies` con `RunContext[SOCDependencies]`):**
  Contiene `db_path: str`, `known_devices_path: str`, y `whitelist_ips: tuple[str, ...]`.
- **Salida Estructurada del Agente de Triaje:** Usar `output_type=TriageReport` (ya definido en `src/db/models.py` con `severity`, `mitre_technique`, `summary`, `recommended_action`, `rationale`).
- **Herramientas Obligatorias en `src/agents/tools.py`:**
  1. `lookup_local_device(ctx: RunContext[SOCDependencies], ip: str) -> dict`: Consulta `config/known_devices.json`.
  2. `get_recent_alerts(ctx: RunContext[SOCDependencies], limit: int = 10, min_severity: str = "LOW") -> list[dict]`: Consulta SQL parametrizada de solo lectura sobre `alerts`.
  3. `get_ip_history(ctx: RunContext[SOCDependencies], ip: str) -> dict`: Agrega historial de alertas previas de una IP en SQLite.
  4. `propose_containment(ctx: RunContext[SOCDependencies], alert_id: int, target_ip: str, reason: str, action_type: str = "BLOCK_IP") -> str`: Verifica que `target_ip` no esté en `whitelist_ips` ni sea un dispositivo `trusted` e inserta una fila `PENDING` en `proposed_actions` sin ejecutar comandos en el sistema.

---

## 7. Plan de Implementación Restante (Etapas 2 a 5)

- **ETAPA 1 (Completada):** `pyproject.toml`, `config/settings.yaml`, `config/known_devices.json`, `config/known_devices.example.json`, `src/db/models.py`, `src/db/database.py`, `scripts/generate_demo_pcap.py`, `.gitignore`, `GEMINI.md`.
- **ETAPA 2 (Sensor y Machine Learning):**
  - Crear `src/sensor/__init__.py`, `src/sensor/pcap_reader.py`, `src/sensor/feature_extractor.py`, `src/ml/__init__.py`, `src/ml/trainer.py`, `src/ml/detector.py`.
  - Validar entrenando `IsolationForest` con tráfico benigno y detectando el escaneo SYN (`192.168.1.99`) y DGA DNS (`192.168.1.77`) de `data/sample_pcaps/demo_mixed.pcap`, insertando las anomalías en `alerts`.
- **ETAPA 3 (Capa Multi-Agente Local con Ollama):**
  - Crear `src/agents/__init__.py`, `src/agents/llm_provider.py`, `src/agents/tools.py`, `src/agents/triage_agent.py`, `src/agents/assistant_agent.py`.
  - Validar procesando las alertas `NEW` de la Etapa 2 con `qwen2.5:7b` en Ollama y verificando que se actualizan a `TRIAGED` y se generan propuestas `PENDING` en `proposed_actions`.
- **ETAPA 4 (Consola Visual SOC en Streamlit):**
  - Crear `src/enforcement/__init__.py`, `src/enforcement/firewall.py` (modo `SIMULATED` por defecto) y `src/ui/__init__.py`, `src/ui/app.py` (briefing proactivo inicial, KPIs superiores, cola de aprobación Human-in-the-Loop y chat conversacional con `assistant_agent`).
- **ETAPA 5 (Modo Escucha en Vivo y Documentación GitHub):**
  - Crear `src/sensor/live_capture.py` (ingesta en tiempo real mediante subproceso `tshark -T fields`), tests unitarios en `tests/` (`test_features.py`, `test_agents.py`) y redactar `README.md` profesional con diagrama de arquitectura y guía de instalación.

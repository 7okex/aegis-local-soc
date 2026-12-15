# 🛡️ Local Agentic SOC

**Centro de Operaciones de Seguridad (SOC) Personal y Agéntico 100% Local**, diseñado con arquitectura híbrida en dos etapas: filtrado estadístico determinista con **Isolation Forest** (`0` tokens LLM) y razonamiento contextual + triaje **MITRE ATT&CK** ejecutado exclusivamente en local mediante **Ollama** (`qwen2.5:7b`) y **PydanticAI**.

> **Soberanía de Datos y Control Humano:** Ningún paquete, dirección IP o registro de alerta abandona el equipo local. Toda acción de contención propuesta por los agentes queda en cola **Human-in-the-Loop** (`PENDING`) y el módulo de firewall opera estrictamente en modo `SIMULATED` por defecto.

---

## Arquitectura Híbrida en Dos Etapas

```mermaid
flowchart LR
    A["Captura de Red (PCAP Scapy / tshark en vivo)"] --> B["Extractor de 8 Features (Ventanas 10s por src_ip)"]
    B --> C["IsolationForest + StandardScaler (0 Tokens LLM)"]
    C -->|"score >= umbral"| D["Tráfico Normal (Descartado)"]
    C -->|"score < -0.05"| E["SQLite WAL (alerts: status=NEW)"]
    E --> F["Agente de Triaje (PydanticAI + Ollama qwen2.5:7b)"]
    F --> G["Herramientas Locales (known_devices.json / SQLite)"]
    F --> H["Veredicto TriageReport (status=TRIAGED + MITRE ATT&CK)"]
    F --> I["Cola Human-in-the-Loop (proposed_actions: PENDING)"]
    I --> J["Consola Streamlit (127.0.0.1 + Copiloto SOC)"]
    J -->|"Aprobar / Descartar"| K["FirewallEnforcer (Modo SIMULATED)"]
    K --> L["Trazabilidad (audit_log en SQLite WAL)"]
```

### Flujo Técnico
1. **Etapa 1 — Sensor y ML Determinista (0 Tokens):**
   - Ingesta offline de archivos `.pcap`/`.pcapng` (`src/sensor/pcap_reader.py`) o escucha en vivo mediante `tshark -T fields` (`src/sensor/live_capture.py`).
   - Agregación en ventanas deslizantes de **10 segundos por `src_ip`** (`src/sensor/feature_extractor.py`) calculando 8 métricas numéricas: `packet_count`, `byte_count`, `unique_dst_ips`, `unique_dst_ports`, `syn_ack_ratio`, `avg_packet_size`, `dns_query_count` y `max_dns_entropy` (entropía de Shannon del subdominio izquierdo).
   - Evaluación en milisegundos con `IsolationForest` (`contamination=0.05`, `random_state=42`) y `StandardScaler` (`src/ml/detector.py`). Las anomalías con `decision_function < -0.05` se registran en `alerts` (`status='NEW'`).
2. **Etapa 2 — Capa Multi-Agente Local (Ollama + PydanticAI):**
   - `triage_agent` (`src/agents/triage_agent.py`) analiza cada alerta `NEW`, consulta el inventario local (`lookup_local_device`) y reincidencia (`get_ip_history`), asigna severidad + técnica **MITRE ATT&CK** en un `TriageReport` estructurado y registra propuestas `PENDING` en `proposed_actions`.
   - `assistant_agent` (`src/agents/assistant_agent.py`) genera un briefing ejecutivo inicial en la consola visual y responde consultas en español basándose exclusivamente en registros reales de SQLite.

---

## Stack Tecnológico 100% Local

| Capa | Tecnología | Uso en el proyecto |
| :--- | :--- | :--- |
| **Runtime y Gestor** | Python `>=3.12` + `uv` | Gestión reproducible de dependencias (`pyproject.toml`, `uv.lock`) |
| **Captura de Red** | `scapy==2.8.0` / `tshark` (Wireshark) | Lectura offline de `.pcap` y captura en tiempo real por campos (`-T fields`) |
| **Machine Learning** | `scikit-learn==1.10.0`, `pandas`, `numpy`, `joblib` | `IsolationForest` + `StandardScaler` entrenados sobre tráfico benigno |
| **Inferencia LLM Local** | Ollama (`http://127.0.0.1:11434/v1`) | Modelo `qwen2.5:7b` ejecutado 100% en local (sin SDKs ni APIs cloud) |
| **Orquestación Agéntica** | `pydantic-ai>=2.81.0`, `pydantic>=2.7.0` | `OllamaModel` + `OllamaProvider`, herramientas tipadas y salida `TriageReport` |
| **Persistencia y Auditoría** | `sqlite3` (Modo `WAL`, `foreign_keys=ON`) | Tablas `alerts`, `proposed_actions` y `audit_log` en `data/soc.db` |
| **Consola Visual** | `streamlit>=1.68.0` | KPIs, cola Human-in-the-Loop, historial de alertas y Copiloto SOC |

---

## Instalación y Puesta en Marcha (Windows y Linux)

### 1. Requisitos previos
- Python `>=3.12` y [`uv`](https://docs.astral.sh/uv/).
- [Ollama](https://ollama.com/) instalado y ejecutándose localmente en `http://127.0.0.1:11434`.
- *(Opcional, solo para captura en vivo)* `tshark` (incluido en Wireshark con Npcap en Windows o `sudo apt-get install tshark` en Debian/Ubuntu).

### 2. Clonar e instalar dependencias
```bash
git clone <URL_DEL_REPOSITORIO>
cd local-agentic-soc
uv sync --extra dev
```

### 3. Descargar el modelo LLM local en Ollama
```bash
ollama pull qwen2.5:7b
```

### 4. Configurar inventario local de dispositivos
Copia la plantilla de dispositivos de confianza y ajústala a tu red sin subir tu inventario real a Git (`config/known_devices.json` está ignorado en `.gitignore`):

**Windows (PowerShell):**
```powershell
Copy-Item config\known_devices.example.json config\known_devices.json
```

**Linux / macOS:**
```bash
cp config/known_devices.example.json config/known_devices.json
```

### 5. Ejecutar el pipeline completo de demostración
```bash
# 1. Inicializar SQLite en modo WAL (tablas alerts, proposed_actions y audit_log)
uv run python -m src.db.database

# 2. Generar PCAP sintético reproducible (tráfico normal + escaneo SYN + DNS DGA)
uv run python scripts/generate_demo_pcap.py

# 3. Entrenar IsolationForest + StandardScaler sobre tráfico benigno
uv run python -m src.ml.trainer

# 4. Detectar anomalías en demo_mixed.pcap e insertar alertas NEW en data/soc.db
uv run python -m src.ml.detector --pcap data/sample_pcaps/demo_mixed.pcap

# 5. Ejecutar el Agente de Triaje local con Ollama (NEW -> TRIAGED + PENDING)
uv run python -m src.agents.triage_agent

# 6. Arrancar la Consola Visual SOC en Streamlit (127.0.0.1)
uv run streamlit run src/ui/app.py
```

### 6. Modo Escucha en Vivo (Etapa 5)
Asegúrate de configurar `network.interface` en `config/settings.yaml` (o pásalo por `--interface`) y tener `tshark` en el `PATH`:
```bash
uv run python -m src.sensor.live_capture --interface eth0
```
Pulsa `Ctrl+C` para detener la captura limpiamente y volcar la última ventana al modelo ML.

---

## Seguridad y Cumplimiento Normativo en España (ENS, RGPD/LOPDGDD y CCN-STIC)

El proyecto incorpora controles técnicos alineados con el marco normativo español de ciberseguridad y privacidad:

1. **Esquema Nacional de Seguridad — ENS (Real Decreto 311/2022):**
   - **Trazabilidad y Registro de Actividad (`audit_log`):** Cada evento crítico (creación de propuestas `PROPOSAL_CREATED`, bloqueos preventivos por política `WHITELIST_BLOCKED` / `POLICY_BLOCKED_WHITELIST`, aprobaciones simuladas `ACTION_APPROVED_SIMULATED` y descartes `ACTION_REJECTED`) queda registrado con marca temporal UTC, actor, IP objetivo y detalle en la tabla `audit_log` de SQLite en modo WAL (`compliance.audit_enabled: true`).
   - **Supervisión Humana y Control de Cambios (Human-in-the-Loop):** Ningún agente LLM tiene capacidad de ejecutar comandos de sistema operativo. `src/enforcement/firewall.py` opera estrictamente en modo `SIMULATED` por defecto (sin `subprocess` ni `os.system` en el módulo de enforcement).
   - **Protección de Activos Críticos:** Las IPs en `whitelist_ips` (`127.0.0.1`, `192.168.1.1`, `8.8.8.8`, `1.1.1.1`) y los dispositivos con `"trusted": true` en `config/known_devices.json` están protegidos tanto en las herramientas de los agentes como en `FirewallEnforcer.validate_target_ip`.
   - **Bastionado de Interfaz Web:** `.streamlit/config.toml` restringe el servidor a `address = "127.0.0.1"` y activa `enableXsrfProtection = true`.

2. **RGPD (UE 2016/679) y LOPDGDD (Ley Orgánica 3/2018):**
   - **Privacidad desde el Diseño y Soberanía Local:** Toda la inferencia de IA se ejecuta en `http://127.0.0.1:11434/v1` (validado en `src/agents/llm_provider.py`), prohibiendo SDKs cloud (`openai`, `anthropic`, `google-genai`) y deshabilitando telemetría de Streamlit (`gatherUsageStats = false`).
   - **Minimización de Datos:** Solo se persisten agregados estadísticos de ventanas de 10s y metadatos de alerta; no se almacenan cargas útiles completas (*payloads*) de paquetes en SQLite.
   - **Limitación del Plazo de Conservación:** `config/settings.yaml` define `compliance.retention_days: 30` y `src/db/database.py` expone `purge_expired_records(retention_days)` para purgar de forma referencialmente íntegra alertas, propuestas y registros de auditoría vencidos.

3. **Guías CCN-STIC y Defensa frente a Ataques a IA:**
   - **Mitigación de *Indirect Prompt Injection*:** En `src/agents/triage_agent.py` y `src/agents/assistant_agent.py`, los indicadores extraídos de red (IPs, dominios, JSON de features y resúmenes) se sanean y delimitan explícitamente dentro de bloques `<UNTRUSTED_NETWORK_TELEMETRY>...</UNTRUSTED_NETWORK_TELEMETRY>` y `<OPERATOR_QUERY>...</OPERATOR_QUERY>`, instruyendo a los modelos a ignorar cualquier directiva embebida en telemetría.
   - **Prevención de Inyección de Comandos y SQLi:** Validación estricta de IPs con `ipaddress.ip_address`, consultas SQL exclusivamente parametrizadas (`?`) y ejecución de `tshark` mediante lista de argumentos sin `shell=True`.

---

## Flujo de Uso Human-in-the-Loop

1. El sensor ML inserta anomalías en `alerts` con `status='NEW'`.
2. `triage_agent` las clasifica (`status='TRIAGED'`), asigna severidad y técnica MITRE ATT&CK, y genera propuestas `PENDING` en `proposed_actions`.
3. En la consola Streamlit (`src/ui/app.py`):
   - **Cabecera KPI:** Resume alertas totales, severidad `HIGH`/`CRITICAL` y bloqueos `PENDING`.
   - **Panel izquierdo:** Permite revisar la vista previa del comando (`sudo ufw deny from ...`), justificación técnica y pulsar **Aprobar y Ejecutar (Simulado)** (`EXECUTED` + `executed_at`) o **Descartar** (`REJECTED`), además de filtrar la tabla de incidentes.
   - **Panel derecho (Copiloto SOC):** Genera un briefing ejecutivo automático al iniciar sesión y permite consultar en vivo sobre `data/soc.db`.

---

## Estructura del Repositorio y Tests

```text
local-agentic-soc/
├── .streamlit/config.toml        # Bastionado loopback (127.0.0.1), XSRF y sin telemetría
├── config/
│   ├── settings.yaml             # Parámetros de red, ML, Ollama, enforcement y compliance
│   └── known_devices.example.json
├── scripts/generate_demo_pcap.py # Generador reproducible de tráfico mixto de prueba
├── src/
│   ├── db/                       # Modelos Pydantic v2 y SQLite WAL + audit_log + purga RGPD
│   ├── sensor/                   # Lectura PCAP, captura en vivo (tshark) y 8 features
│   ├── ml/                       # Entrenamiento y detección con IsolationForest
│   ├── agents/                   # Proveedor Ollama local, herramientas, triaje y asistente
│   ├── enforcement/              # FirewallEnforcer en modo SIMULATED
│   └── ui/                       # Consola Streamlit Human-in-the-Loop + Copiloto SOC
└── tests/
    ├── test_features.py          # 8 features, entropía de Shannon, tshark TSV y ML
    └── test_agents.py            # Whitelist, modo SIMULATED, audit_log, purga RGPD y mocks
```

Ejecutar la suite de pruebas unitarias (sin requerir servicio Ollama activo):
```bash
uv run pytest -v
```

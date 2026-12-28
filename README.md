<div align="center">

# 🛡️ Aegis Local SOC

**Autonomous Agentic Security Operations Center · Local-First · ENS & RGPD Compliant**

[![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Tests](https://img.shields.io/badge/Tests-25%2F25%20Passing-2EA44F?style=for-the-badge&logo=pytest&logoColor=white)](#verificación-y-suite-de-pruebas)
[![Compliance](https://img.shields.io/badge/Compliance-ENS%20RD%20311%2F2022%20%7C%20RGPD-0A66C2?style=for-the-badge)](#auditoría-ejecutiva-ens-y-rgpd)
[![Architecture](https://img.shields.io/badge/Architecture-Local--First%20%2F%20Air--Gapped-111827?style=for-the-badge)](#arquitectura-del-sistema)
[![Release](https://img.shields.io/badge/Release-v2.1.0-2496ED?style=for-the-badge)](#inicio-rápido)

*Plataforma autónoma de detección de intrusiones, triaje agéntico dual-LLM, inteligencia de amenazas (CTI), Threat Hunting estadístico, arquitectura defensiva MITRE D3FEND y contención SOAR Human-in-the-Loop diseñada para operar **100 % en local** sin exposición de telemetría privada.*

</div>

---

## Tabla de Contenidos

- [Visión General](#visión-general)
- [¿Qué Hace la Aplicación por Dentro al Usarla?](#qué-hace-la-aplicación-por-dentro-al-usarla)
- [Arquitectura del Sistema](#arquitectura-del-sistema)
- [Capacidades y Matriz de Detección](#capacidades-y-matriz-de-detección)
- [Inicio Rápido](#inicio-rápido)
- [Despliegue con Docker Compose](#despliegue-con-docker-compose)
- [Variables de Entorno](#variables-de-entorno)
- [Auditoría Ejecutiva ENS y RGPD](#auditoría-ejecutiva-ens-y-rgpd)
- [Estructura del Repositorio](#estructura-del-repositorio)
- [Verificación y Suite de Pruebas](#verificación-y-suite-de-pruebas)

---

## Visión General

**Aegis Local SOC (v2.1)** transforma un entorno local o *Home Lab* en un centro de operaciones de seguridad autónomo con soberanía total del dato:

- **Soberanía y Privacidad por Diseño:** Todo el procesamiento de paquetes, inferencia ML, almacenamiento en SQLite WAL y triaje LLM se ejecuta localmente (por defecto en **Ollama** con `qwen2.5:7b`). Un **Guardián de Privacidad RFC 1918** bloquea cualquier consulta externa sobre direcciones privadas o de *loopback*.
- **Doctrina SOC Integrada en los Agentes (`config/soc_analyst_skill.md`):** Los agentes de triaje y asistencia operan bajo directrices de analista SOC (análisis de protocolos TCP/IP y DNS, validación estadística de modelos ML contra `known_devices.json` y *whitelist*, privacidad CTI, contención HITL y defensa ante *Prompt Injection* en la telemetría).
- **Detección Híbrida (ML + Reglas Deterministas):** Combina aprendizaje no supervisado (*Isolation Forest* sobre 8 métricas de flujo) con reglas deterministas alineadas con **MITRE ATT&CK**.
- **Arquitecto Defensivo Multicapa (MITRE D3FEND):** Genera planes de contención adaptados al vector detectado (reglas de firewall `netsh`/`iptables`, bloqueo de subredes CIDR, limitación de tasa y endurecimiento de kernel `sysctl`), en lugar de limitarse a bloquear una única IP.
- **Caza Proactiva de Amenazas (*Threat Hunting*):** Identifica implantes ocultos de *Command & Control* mediante análisis de regularidad temporal ($CV = \sigma / \mu$) y exfiltración DNS lenta de alta entropía.
- **SOAR *Human-in-the-Loop* (HITL):** Ninguna regla de bloqueo en firewall se aplica sin validación explícita del analista en la consola táctica, protegiendo automáticamente activos críticos y *gateways* en *whitelist*.

---

## ¿Qué Hace la Aplicación por Dentro al Usarla?

Cuando abres la interfaz web o ejecutas los scripts, ocurren estos 4 procesos en secuencia:

1. **Captura y extracción de 8 métricas (`src/sensor/`, `src/ml/`):** El sensor agrupa paquetes de red (en vivo vía `tshark` o desde `.pcap`) en **ventanas de 10 segundos** por IP de origen y calcula `packet_count`, `byte_count`, `unique_dst_ips`, `unique_dst_ports`, `syn_ack_ratio`, `avg_packet_size`, `dns_query_count` y `max_dns_entropy` (entropía de Shannon en subdominios DNS). *IsolationForest* puntúa cada ventana y guarda las anomalías con estado `NEW` en `data/soc.db`.
2. **Triaje autónomo y correlación CTI (`src/agents/triage_agent.py`, `src/cti/`):** Al ejecutar el triaje, se comprueba si la IP pertenece a `known_devices.json` o a la *whitelist*, se clasifica la severidad (`LOW` a `CRITICAL`) y la técnica **MITRE ATT&CK** (con `qwen2.5:7b` o motor determinista de respaldo) y se correlacionan las IPs externas con inteligencia OSINT sin enviar rangos privados RFC 1918.
3. **Generación de playbook defensivo (`src/agents/mitigation_architect.py`):** Para alertas `HIGH` o `CRITICAL` no confiables, se construye una propuesta `PENDING` en la cola SOAR con reglas adaptadas al ataque (firewall perimetral, subred CIDR o bloqueo de DNS saliente no autorizado + *hardening* de kernel).
4. **Aprobación humana y auditoría (`src/ui/app.py`, `scripts/export_incident_report.py`):** En la consola revisas cada propuesta y decides **Aprobar y aplicar** o **Rechazar** (en modo simulado de auditoría o modo activo sobre firewall). Toda acción queda registrada en `audit_log` y puede exportarse a informes ENS en `reports/`.

---

## Arquitectura del Sistema

```text
┌─────────────────────────────────────────────────────────────────────────────────────┐
│                          AEGIS LOCAL SOC v2.1 — PIPELINE E2E                        │
└─────────────────────────────────────────────────────────────────────────────────────┘

  [ Tráfico de Red / PCAP ]
             │
             ▼
┌─────────────────────────┐     8 métricas de flujo      ┌────────────────────────────┐
│  1. LIVE SENSOR (10s)   │ ───────────────────────────► │ 2. MOTOR HÍBRIDO ML+MITRE  │
│  tshark / scapy         │     + Entropía Shannon DNS   │ IsolationForest + 5 Reglas │
└─────────────────────────┘                              └─────────────┬──────────────┘
                                                                       │
             ┌─────────────────────────────────────────────────────────┘
             ▼
┌─────────────────────────┐     Guardia RFC 1918         ┌────────────────────────────┐
│  3. ENRIQUECEDOR CTI    │ ◄──────────────────────────► │  4. PROACTIVE THREAT HUNT  │
│  Feodo · URLhaus · SQL  │     Caché OSINT Local        │  C2 Beaconing (CV) & DNS   │
└────────────┬────────────┘                              └─────────────┬──────────────┘
             │                                                         │
             └────────────────────────┬────────────────────────────────┘
                                      ▼
                       ┌─────────────────────────────┐
                       │     SQLite WAL (soc.db)     │
                       │  alerts · hunt_findings ·   │
                       │  proposed_actions · audit   │
                       └──────────────┬──────────────┘
                                      │
          ┌───────────────────────────┼───────────────────────────┐
          ▼                           ▼                           ▼
┌───────────────────┐     ┌───────────────────────┐     ┌───────────────────────┐
│ 5. CONSOLA UI     │     │  ARQUITECTO D3FEND    │     │  7. AUDITORÍA ENS     │
│ Streamlit + SOAR  │     │  CIDR + Firewall +    │     │  Informes .md y .pdf  │
│ Aprobación HITL   │     │  Kernel Hardening     │     │  RD 311/2022 & RGPD   │
└───────────────────┘     └───────────────────────┘     └───────────────────────┘
```

---

## Capacidades y Matriz de Detección

| Capa / Módulo | Motor Técnico | Cobertura y Métricas Clave | Salida Operativa |
| :--- | :--- | :--- | :--- |
| **Sensor en Vivo**<br>`src/sensor/live_capture.py` | `tshark` / `scapy` + Shannon Entropy | Ventanas de 10s, ratio `SYN/ACK`, puertos/IPs únicos, entropía subdominios DNS | `FlowWindow` + Alertas en tiempo real |
| **Detección Híbrida**<br>`src/ml/` | `IsolationForest` + Motor de Reglas | `RULE-001` a `RULE-005` mapeadas a MITRE ATT&CK (`T1046`, `T1110`, `T1048`, `T1498`, etc.) | Score híbrido ponderado + severidad |
| **Inteligencia CTI**<br>`src/cti/enricher.py` | Feodo Tracker, URLhaus, AbuseIPDB | Caché SQLite local con TTL + bloqueo estricto de IPs RFC 1918 / loopback | Elevación automática a `CRITICAL` |
| **Threat Hunting**<br>`src/agents/hunter_agent.py` | Estadística temporal + Entropía | **C2 Beaconing** ($CV = \sigma / \mu$) y **Slow DNS Tunneling** (`T1071.001`, `T1048.003`) | Hallazgos en `hunt_findings` + propuesta SOAR |
| **Arquitecto D3FEND**<br>`src/agents/mitigation_architect.py` | Playbooks Multicapa + MITRE D3FEND | Subredes CIDR, limitación de tasa (`hashlimit`), bloqueo DNS saliente y `sysctl` | Comando SOAR + justificación defensiva |
| **SOAR & Consola UI**<br>`src/ui/app.py` | Streamlit + PydanticAI + Whitelist | Cola de aprobación manual (`PENDING` → `EXECUTED`/`REJECTED`) + vistas modulares | Reglas `netsh` / `iptables` auditadas |

---

## Inicio Rápido

### 1. Requisitos previos
- **Python 3.12+** con entorno virtual activo (`.venv`).
- **Opcional:** `tshark` (Wireshark CLI) en el `PATH` para captura de paquetes en vivo y **Ollama** en `localhost:11434` con el modelo `qwen2.5:7b` (`ollama pull qwen2.5:7b`). Si Ollama no está activo, el triaje usa automáticamente su respaldo determinista.

### 1.1. Bootstrap desde clon limpio (PCAP demo, modelo ML y SQLite)

Tras clonar el repositorio e instalar dependencias (`uv pip install -e ".[dev]"` o `pip install -e ".[dev]"`), genera los artefactos locales obligatorios (ignorados por `.gitignore`) en un solo comando idempotente:

```bash
python -m scripts.bootstrap
```

Por debajo ejecuta, solo si faltan (usa `--force` para regenerar):
- `python -m scripts.generate_demo_pcap` -> `data/sample_pcaps/demo_mixed.pcap`
- `python -m src.ml.trainer` -> `data/models/isolation_forest.joblib` y `scaler.joblib`
- `src.db.database.init_db(...)` -> inicializa `data/soc.db`

### 2. Ejecutar la suite de validación (25 tests)
```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

### 3. Simular una cadena de ataque multi-etapa (Demo E2E)
Genera un escaneo de puertos (`T1046`), pulsos periódicos de *C2 Beaconing* y exfiltración DNS de alta entropía, ejecutando triaje, enriquecimiento CTI y generación de propuestas SOAR:
```powershell
.\.venv\Scripts\python.exe scripts/purple_team_sim.py --db-path data/soc.db
```

### 4. Iniciar la Consola SOC
```powershell
.\.venv\Scripts\streamlit.exe run src/ui/app.py
```

### 5. Capturar tráfico real de tu interfaz de red
```powershell
.\.venv\Scripts\python.exe -m src.sensor.live_capture --interface "Wi-Fi" --window-sec 10 --cycles 1
```

### 6. Generar Informe Ejecutivo de Auditoría ENS (Markdown y PDF)
```powershell
.\.venv\Scripts\python.exe scripts/export_incident_report.py --format both --output-dir reports
```

---

## Despliegue con Docker Compose

Despliega simultáneamente la consola web (`aegis-soc-console`) y el *worker* autónomo (`aegis-soc-worker`) compartiendo persistencia en `./data`:

```bash
docker compose up -d --build
```

- **Consola Web SOC:** `http://localhost:8501`
- **Detener servicios:** `docker compose down`

---

## Variables de Entorno

| Variable | Descripción | Valor por Defecto |
| :--- | :--- | :--- |
| `SOC_LLM_PROVIDER` | Proveedor de inferencia agéntica (`ollama`, `vllm`, `openai`) | `ollama` |
| `OLLAMA_BASE_URL` | Endpoint de la API local compatible con OpenAI | `http://127.0.0.1:11434/v1` |
| `ABUSEIPDB_API_KEY` | Clave opcional para enriquecimiento externo (solo IPs públicas) | `""` *(desactivado)* |
| `SOC_WEBHOOK_URL` | URL de Webhook (Discord / Slack) para alertas `CRITICAL` | `""` *(desactivado)* |
| `SOC_TELEGRAM_BOT_TOKEN` | Token de bot de Telegram para alertas push alternativas | `""` *(desactivado)* |
| `SOC_TELEGRAM_CHAT_ID` | ID del chat o canal destino en Telegram | `""` *(desactivado)* |

---

## Auditoría Ejecutiva ENS y RGPD

El módulo `scripts/export_incident_report.py` genera entregables listos para auditoría conforme al **Esquema Nacional de Seguridad (RD 311/2022)** y **RGPD**:

- **Métricas Tier-1:** Total de alertas, tasa de resolución, acciones SOAR aprobadas/rechazadas y nivel de riesgo global.
- **Trazabilidad MITRE ATT&CK y D3FEND:** Desglose de técnicas detectadas, playbooks multicapa y hallazgos proactivos de *C2 Beaconing* y exfiltración DNS.
- **Retención y Minimización de Datos:** Purga automática de registros expirados y bloqueo de consulta externa sobre activos internos RFC 1918.

---

## Estructura del Repositorio

```text
local-agentic-soc/
├── config/
│   ├── settings.yaml                 # Configuración de tenant, whitelist y parámetros ML/SOAR
│   ├── known_devices.json            # Inventario de dispositivos internos conocidos
│   └── soc_analyst_skill.md          # Doctrina operativa SOC inyectada a los agentes LLM
├── data/                             # Base de datos SQLite WAL (soc.db) y caché CTI local
├── reports/                          # Informes ejecutivos ENS exportados (.md y .pdf)
├── scripts/
│   ├── export_incident_report.py     # Generador de informes ejecutivos ENS / RGPD
│   └── purple_team_sim.py            # Simulador de cadena de ataque (Kill Chain de 4 fases)
├── src/
│   ├── agents/                       # Triaje LLM, asistente, hunter y mitigation_architect
│   ├── alerts/                       # Notificador Webhook con control de cooldown en SQLite
│   ├── cti/                          # Enriquecimiento OSINT y guardián de privacidad RFC 1918
│   ├── db/                           # Modelos Pydantic y capa de persistencia SQLite
│   ├── ml/                           # Isolation Forest y motor determinista de reglas MITRE
│   ├── sensor/                       # Captura de red en vivo (ventanas 10s + entropía Shannon)
│   └── ui/                           # Consola operativa en Streamlit
├── tests/                            # Suite de 25 tests unitarios y de integración E2E
├── Dockerfile
├── docker-compose.yml
└── pyproject.toml
```

---

## Verificación y Suite de Pruebas

La estabilidad del sistema está respaldada por **25 pruebas automatizadas** que cubren aislamiento de *whitelist*, cumplimiento RGPD, extracción de características de red, detección híbrida ML/MITRE, privacidad CTI, caza estadística de beacons C2, playbooks MITRE D3FEND y flujo completo E2E:

```text
tests/test_agents.py            -> 5 passed (SOAR HITL, whitelist, purga RGPD, agentes LLM)
tests/test_features.py          -> 4 passed (Entropía Shannon, ventanas 8-features, tshark parser)
tests/test_stage6.py            -> 3 passed (Proveedores LLM, 5 reglas MITRE, worker autónomo)
tests/test_stage7.py            -> 3 passed (Purple Team replay, confirmación live, informe ENS)
tests/test_stage8.py            -> 1 passed (Ciclo de vida MSSP y KPIs de consola)
tests/test_stage9_cti.py        -> 2 passed (Guardia RFC 1918 y caché OSINT local)
tests/test_stage10_hunter.py    -> 2 passed (Coeficiente de variación C2 y caza DNS lenta)
tests/test_stage11_v2_e2e.py    -> 3 passed (Escalado SOAR, sensor en vivo, cadena de ataque E2E)
tests/test_stage12_architect.py -> 2 passed (Subredes CIDR DDoS, hardening sysctl y bloqueo DNS)
```

---

## Enfoque Open Source y Proveedores LLM

El flujo completo funciona con software abierto y en local usando **Ollama** (`qwen2.5:7b`), **vLLM** o el modo determinista `heuristic` (sin modelo de lenguaje). El proveedor `enterprise_api` es estrictamente opcional mediante clave propia en `SOC_LLM_API_KEY`. La captura en vivo invoca `tshark` como binario externo del sistema vía subproceso, sin enlazar librerías GPL dentro del código Python.

Consulta `config/settings.example.yaml` y `config/known_devices.example.json` como plantillas neutras.

---

## Limitaciones Conocidas y Roadmap

- **Detección ML pura vs híbrida:** En la versión actual, `high_entropy_dns_count` se usa en el motor de reglas (`RULE-003`) pero sigue excluido del vector de 8 *features* de `IsolationForest`. Por ello, el ML puro separa bien anomalías de volumen/puertos (`ROC-AUC = 0.800` en la suite de evasiones de `scripts/benchmark_pipeline.py`), mientras que el túnel DNS recae hoy en las reglas deterministas.
- **Roadmap `v2.3`:**
  - **ML v2:** Incorporar subdominios únicos de alta entropía al vector ML y recalibrar el peso del baseline real en `src/ml/trainer.py`.
  - **Ingesta opcional de Suricata (`eve.json`):** Perfil opcional (`--profile suricata`) para correlacionar firmas comunitarias ET Open y metadatos TLS/SSH/HTTP sin penalizar equipos ligeros (8 GB RAM).

---

## Licencia

Distribuido bajo licencia **MIT**. Consulta el archivo [LICENSE](LICENSE) para más detalles.

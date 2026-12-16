<div align="center">

# 🛡️ Aegis Local SOC

**Autonomous Agentic Security Operations Center · Local-First · ENS & RGPD Compliant**

[![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Tests](https://img.shields.io/badge/Tests-23%2F23%20Passing-2EA44F?style=for-the-badge&logo=pytest&logoColor=white)](#verificación-y-suite-de-pruebas)
[![Compliance](https://img.shields.io/badge/Compliance-ENS%20RD%20311%2F2022%20%7C%20RGPD-0A66C2?style=for-the-badge)](#auditoría-ejecutiva-ens-y-rgpd)
[![Architecture](https://img.shields.io/badge/Architecture-Local--First%20%2F%20Air--Gapped-111827?style=for-the-badge)](#arquitectura-del-sistema)
[![Docker](https://img.shields.io/badge/Docker-Compose%20Ready-2496ED?style=for-the-badge&logo=docker&logoColor=white)](#despliegue-con-docker-compose)

*Plataforma autónoma de detección de intrusiones, triaje agéntico dual-LLM, inteligencia de amenazas (CTI), Threat Hunting estadístico y contención SOAR Human-in-the-Loop diseñada para operar **100 % en local** sin exposición de telemetría privada.*

</div>

---

## Tabla de Contenidos

- [Visión General](#visión-general)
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

**Aegis Local SOC (v2.0)** transforma un entorno local o *Home Lab* en un centro de operaciones de seguridad autónomo con soberanía total del dato:

- **Soberanía y Privacidad por Diseño:** Todo el procesamiento de paquetes, inferencia ML, almacenamiento en SQLite WAL y triaje LLM se ejecuta localmente. Un **Guardián de Privacidad RFC 1918** bloquea cualquier consulta externa sobre direcciones privadas o de *loopback*.
- **Detección Híbrida (ML + Reglas Deterministas):** Combina aprendizaje no supervisado (*Isolation Forest* sobre 8 métricas de flujo) con reglas deterministas alineadas con **MITRE ATT&CK**.
- **Caza Proactiva de Amenazas (*Threat Hunting*):** Identifica implantes ocultos de *Command & Control* mediante análisis de regularidad temporal ($CV = \sigma / \mu$) y exfiltración DNS lenta de alta entropía.
- **SOAR *Human-in-the-Loop* (HITL):** Ninguna regla de bloqueo en firewall se aplica sin validación explícita del analista en la consola táctica, protegiendo automáticamente activos críticos y *gateways* en *whitelist*.

---

## Arquitectura del Sistema

```text
┌─────────────────────────────────────────────────────────────────────────────────────┐
│                          AEGIS LOCAL SOC v2.0 — PIPELINE E2E                        │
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
│ 5. CONSOLA HUD    │     │  6. NOTIFICADOR PUSH  │     │  7. AUDITORÍA ENS     │
│ Streamlit + SOAR  │     │  Discord / Telegram   │     │  Informes .md y .pdf  │
│ Aprobación HITL   │     │  Cooldown Anti-Fatiga │     │  RD 311/2022 & RGPD   │
└───────────────────┘     └───────────────────────┘     └───────────────────────┘
```

---

## Capacidades y Matriz de Detección

| Capa / Módulo | Motor Técnico | Cobertura y Métricas Clave | Salida Operativa |
| :--- | :--- | :--- | :--- |
| **Sensor en Vivo**<br>`src/sensor/live_capture.py` | `tshark` / `scapy` + Shannon Entropy | Ventanas de 10s, ratio `SYN/ACK`, puertos/IPs únicos, entropía subdominios DNS | `FlowWindow` + Alertas en tiempo real |
| **Detección Híbrida**<br>`src/ml/` | `IsolationForest` + Motor de Reglas | `RULE-001` a `RULE-005` mapeadas a MITRE ATT&CK (`T1046`, `T1110`, `T1048`, etc.) | Score híbrido ponderado + severidad |
| **Inteligencia CTI**<br>`src/cti/enricher.py` | Feodo Tracker, URLhaus, AbuseIPDB | Caché SQLite local con TTL + bloqueo estricto de IPs RFC 1918 / loopback | Elevación automática a `CRITICAL` |
| **Threat Hunting**<br>`src/agents/hunter_agent.py` | Estadística temporal + Entropía | **C2 Beaconing** ($CV = \sigma / \mu$) y **Slow DNS Tunneling** (`T1071.001`, `T1048.003`) | Hallazgos en `hunt_findings` + propuesta SOAR |
| **SOAR & Consola HUD**<br>`src/ui/app.py` | Streamlit + PydanticAI + Whitelist | Cola de aprobación manual (`PENDING` → `APPROVED`/`REJECTED`) + botones tácticos | Reglas `netsh` / `iptables` auditadas |
| **Alertas Push**<br>`src/alerts/notifier.py` | Webhooks HTTP (Discord / Telegram) | Filtrado `HIGH`/`CRITICAL` + deduplicación con ventana de *cooldown* en SQLite | Notificación instantánea sin fatiga |

---

## Inicio Rápido

### 1. Requisitos previos
- **Python 3.12+** con entorno virtual activo (`.venv`).
- **Opcional:** `tshark` (Wireshark CLI) en el `PATH` para captura de paquetes en vivo y **Ollama** en `localhost:11434` para triaje agéntico con LLM local.

### 2. Ejecutar la suite de validación (23 tests)
```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

### 3. Simular una cadena de ataque multi-etapa (Demo E2E)
Genera un escaneo de puertos (`T1046`), 4 pulsos periódicos de *C2 Beaconing* contra un indicador malicioso conocido (`T1071.001`) y exfiltración DNS de alta entropía (`T1048.003`), ejecutando automáticamente el triaje, el enriquecimiento CTI y el escalado SOAR:
```powershell
.\.venv\Scripts\python.exe scripts/simulate_attack_chain.py --db-path data/soc.db
```

### 4. Iniciar la Consola Táctica SOC (Cyberpunk HUD)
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

Despliega simultáneamente la consola web (`aegis-soc-console`) y el *worker* autónomo de triaje, sincronización CTI y *Threat Hunting* (`aegis-soc-worker`) compartiendo persistencia en `./data`:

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
| `OLLAMA_BASE_URL` | Endpoint de la API local compatible con OpenAI | `http://localhost:11434/v1` |
| `ABUSEIPDB_API_KEY` | Clave opcional para enriquecimiento externo (solo IPs públicas) | `""` *(desactivado)* |
| `SOC_WEBHOOK_URL` | URL de Webhook (Discord / Slack) para alertas `CRITICAL` | `""` *(desactivado)* |
| `SOC_TELEGRAM_BOT_TOKEN` | Token de bot de Telegram para alertas push alternativas | `""` *(desactivado)* |
| `SOC_TELEGRAM_CHAT_ID` | ID del chat o canal destino en Telegram | `""` *(desactivado)* |

---

## Auditoría Ejecutiva ENS y RGPD

El módulo `scripts/export_incident_report.py` genera entregables listos para auditoría conforme al **Esquema Nacional de Seguridad (RD 311/2022)** y **RGPD**:

- **Métricas Tier-1:** Total de alertas, tasa de resolución, acciones SOAR aprobadas/rechazadas y nivel de riesgo global.
- **Trazabilidad MITRE ATT&CK:** Desglose de técnicas detectadas y hallazgos proactivos de *C2 Beaconing* y exfiltración DNS.
- **Retención y Minimización de Datos:** Purga automática de registros expirados y enmascaramiento de activos internos en consultas externas.

---

## Estructura del Repositorio

```text
local-agentic-soc/
├── config/
│   └── settings.yaml                 # Configuración de tenant, whitelist y parámetros ML/SOAR
├── data/                             # Base de datos SQLite WAL (soc.db) y caché CTI local
├── reports/                          # Informes ejecutivos ENS exportados (.md y .pdf)
├── scripts/
│   ├── export_incident_report.py     # Generador de informes ejecutivos ENS / RGPD
│   └── simulate_attack_chain.py      # Simulador controlado de cadena de ataque multi-etapa
├── src/
│   ├── agents/                       # Triaje dual-LLM, worker autónomo y Threat Hunter
│   ├── alerts/                       # Notificador Webhook con control de cooldown en SQLite
│   ├── cti/                          # Enriquecimiento OSINT y guardián de privacidad RFC 1918
│   ├── db/                           # Modelos Pydantic y capa de persistencia SQLite
│   ├── ml/                           # Isolation Forest y motor determinista de reglas MITRE
│   ├── sensor/                       # Captura de red en vivo (ventanas 10s + entropía Shannon)
│   └── ui/                           # Consola táctica Cyberpunk HUD en Streamlit
├── tests/                            # Suite de 23 tests unitarios y de integración E2E
├── Dockerfile
├── docker-compose.yml
└── pyproject.toml
```

---

## Verificación y Suite de Pruebas

La estabilidad del sistema está respaldada por **23 pruebas automatizadas** que cubren aislamiento de *whitelist*, cumplimiento RGPD, extracción de características de red, detección híbrida ML/MITRE, privacidad CTI, caza estadística de beacons C2, notificaciones push y flujo completo E2E:

```text
tests/test_agents.py          -> 5 passed (SOAR HITL, whitelist, purga RGPD, agentes LLM)
tests/test_features.py        -> 4 passed (Entropía Shannon, ventanas 8-features, tshark parser)
tests/test_stage6.py          -> 3 passed (Proveedores LLM, 5 reglas MITRE, worker autónomo)
tests/test_stage7.py          -> 3 passed (Purple Team replay, confirmación live, informe ENS)
tests/test_stage8.py          -> 1 passed (Ciclo de vida MSSP y KPIs de consola)
tests/test_stage9_cti.py      -> 2 passed (Guardia RFC 1918 y caché OSINT local)
tests/test_stage10_hunter.py  -> 2 passed (Coeficiente de variación C2 y caza DNS lenta)
tests/test_stage11_v2_e2e.py  -> 3 passed (Escalado SOAR, sensor en vivo, cadena de ataque E2E)
```

# Aegis Local SOC — Centro de Operaciones de Seguridad Autónomo 100 % Local

![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)
![Machine Learning](https://img.shields.io/badge/ML-Isolation%20Forest-FF6F00?logo=scikitlearn&logoColor=white)
![Local LLM](https://img.shields.io/badge/LLM-Ollama%20%2B%20PydanticAI-10B981)
![Compliance](https://img.shields.io/badge/Compliance-MITRE%20ATT%26CK%20%7C%20ENS%20%7C%20RGPD-0284C7)

**Aegis Local SOC** es una plataforma autónoma de detección de intrusiones, triaje inteligente y respuesta supervisada (*SIEM · SOC · SOAR*) diseñada para ejecutarse **100 % en local**, sin suscripciones cloud, sin costes de API y con soberanía total sobre la telemetría de red.

> **Documentación Técnica Completa:** Consulta la memoria arquitectónica en [`docs/Aegis_Local_SOC_Arquitectura_y_Guia.pdf`](docs/Aegis_Local_SOC_Arquitectura_y_Guia.pdf).

---

## Arquitectura Híbrida en Dos Etapas (ML + Agentes Locales)

Analizar cada paquete de red directamente con un LLM es inviable por latencia y consumo de memoria. Aegis Local SOC desacopla la detección estadística del razonamiento semántico:

1. **Etapa 1 — Sensor y Machine Learning Determinista (0 Tokens LLM):**
   - Captura tráfico en vivo con `tshark` (`src/sensor/live_capture.py`) o ingesta capturas `.pcap` con `Scapy` (`src/sensor/pcap_reader.py`).
   - Agrupa los flujos en ventanas deslizantes de **10 segundos por IP origen** y calcula **8 características matemáticas** (`src/sensor/feature_extractor.py`).
   - Un modelo `IsolationForest` (`src/ml/detector.py`) evalúa cada ventana en milisegundos, descartando más del 98 % del tráfico legítimo y persistiendo las anomalías en SQLite (`data/soc.db` en modo `WAL`).
2. **Etapa 2 — Orquestación Multi-Agente Local (Ollama + PydanticAI):**
   - El **Agente de Triaje** (`src/agents/triage_agent.py`) procesa las alertas `NEW`, consulta el inventario local (`config/known_devices.json`) e historial de IP mediante herramientas tipadas (`src/agents/tools.py`), clasifica la táctica según **MITRE ATT&CK** (`T1046`, `T1110`, `T1071.004`, `T1048`) y propone reglas de mitigación en estado `PENDING`.
   - El **Copiloto SOC** (`src/agents/assistant_agent.py`) permite interrogar el estado de la red en lenguaje natural usando `qwen2.5:7b` en local (`http://127.0.0.1:11434/v1`).
3. **Etapa 3 — Contención Human-in-the-Loop (HITL) y Auditoría ENS:**
   - La consola web (`src/ui/app.py`) ofrece control de acceso RBAC (`PBKDF2-HMAC-SHA256` sin contraseñas por defecto), árbol visual *Kill Chain* interactivo, analítica Altair y exportación de evidencias conforme al **ENS (RD 311/2022)** y **RGPD**.
   - Ninguna regla de firewall (`src/enforcement/firewall.py`) se ejecuta sin aprobación explícita de un **Analista Senior**.

---

## Estructura del Repositorio y Flujo de Datos

| Ruta | Descripción y Responsabilidad Técnica |
| :--- | :--- |
| `config/settings.yaml` | Parámetros de subred, ventana temporal (10 s), umbrales ML, modelo Ollama y modo firewall (`SIMULATED` / `ACTIVE`). |
| `config/known_devices.example.json` | Plantilla pública del inventario local de hosts confiables (gateway, estaciones, NAS). |
| `docs/Aegis_Local_SOC_Arquitectura_y_Guia.pdf` | Memoria técnica de arquitectura, ingeniería de características y despliegue. |
| `scripts/generate_demo_pcap.py` | Generador determinista de tráfico mixto (HTTP/DNS legítimo + escaneo SYN + DGA DNS). |
| `scripts/purple_team_sim.py` | Simulador Purple Team de cadena de ataque completa en 4 fases MITRE ATT&CK. |
| `scripts/export_incident_report.py` | Exportador de informes ejecutivos de auditoría ENS y trazabilidad SOAR. |
| `src/db/models.py` y `database.py` | Contratos Pydantic v2 (`FlowWindow`, `AlertRecord`, `TriageReport`) y persistencia SQLite en modo `WAL`. |
| `src/sensor/` | `pcap_reader.py`, `live_capture.py` (`tshark`) y `feature_extractor.py` (8 métricas + Entropía de Shannon). |
| `src/ml/` | `trainer.py` (entrenamiento `StandardScaler` + `IsolationForest`) y `detector.py` (inferencia). |
| `src/agents/` | `llm_provider.py`, `tools.py`, `triage_agent.py`, `assistant_agent.py` y `autonomous_worker.py`. |
| `src/enforcement/firewall.py` | Ejecutor seguro con lista blanca estricta, modo `SIMULATED` por defecto y soporte `ACTIVE`. |
| `src/ui/app.py` | Consola web Streamlit con RBAC seguro, tema claro/oscuro, Altair y Kill Chain táctil. |
| `tests/` | Suite automatizada de 16 pruebas unitarias y de integración E2E con `pytest`. |

---

## Vector de 8 Características Estadísticas (Ventana de 10 s)

| Característica | Tipo | Señal de Amenaza Detectada |
| :--- | :---: | :--- |
| `packet_count` | `int` | Volumen total de paquetes por IP origen; detecta inundaciones y ráfagas agresivas. |
| `byte_count` | `int` | Suma de bytes salientes; identifica exfiltración de datos (`T1048`). |
| `unique_dst_ips` | `int` | Hosts destino distintos contactados; detecta barridos horizontales de red. |
| `unique_dst_ports` | `int` | Puertos destino distintos contactados; indicador principal de reconocimiento (`T1046`). |
| `syn_ack_ratio` | `float` | Relación `TCP_SYN / (TCP_ACK + 1)`; valores `> 5.0` revelan escaneos *TCP SYN Stealth*. |
| `avg_packet_size` | `float` | Tamaño medio de paquete en bytes; sondas uniformes (~60 B) sugieren *heartbeats* C2. |
| `dns_query_count` | `int` | Cantidad de peticiones DNS (puerto 53) emitidas en la ventana de 10 segundos. |
| `max_dns_entropy` | `float` | Entropía de Shannon máxima del subdominio; valores `> 3.8` detectan DGA o túneles DNS (`T1071.004`). |

---

## Instalación y Ejecución Rápida

### 1. Crear entorno virtual e instalar dependencias

    uv venv --python 3.12
    uv sync

### 2. Iniciar el motor LLM local (Ollama)

    ollama serve
    ollama pull qwen2.5:7b

### 3. Validar la suite de pruebas (16 tests)

    pytest -v

### 4. Lanzar la Consola Visual SOC

    streamlit run src/ui/app.py

> En el primer inicio, la pantalla de autenticación te guiará para crear tu cuenta de **Analista Senior** o **Auditor** (cifrada localmente con `PBKDF2-HMAC-SHA256`, sin contraseñas predeterminadas).

---

## Operación en Red Real (Live Capture y Firewall Activo)

- **Sniffing en vivo (`tshark`):** Ajusta `network.interface` en `config/settings.yaml` (ej. `Wi-Fi` o `eth0`) y ejecuta `python -m src.sensor.live_capture` para analizar tráfico real en ventanas de 10 segundos.
- **Mitigación real en Firewall:** Por seguridad, `enforcement.mode` está fijado en `"SIMULATED"`. Para aplicar bloqueos reales en el cortafuegos del sistema operativo al pulsar *Aprobar y Aplicar*, cambia `enforcement.mode` a `"ACTIVE"` en `config/settings.yaml` y ejecuta Streamlit con permisos de administrador.
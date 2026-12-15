# Local Agentic SOC — Sistema Autónomo de Operaciones de Seguridad (Modelo MSSP / ENS)

Arquitectura híbrida y soberana de **Centro de Operaciones de Seguridad (SOC) Autónomo** diseñada para sustituir el triaje manual de nivel 1 (*Zero-Touch Tier-1*) bajo supervisión de un único operador o auditor externo, cumpliendo los controles del **Esquema Nacional de Seguridad (ENS — RD 311/2022)** y el **RGPD**.

---

## 1. Arquitectura Híbrida en Dos Etapas

1. **Capa de Detección Estadística y Determinista (0 Tokens LLM):**
   * **Captura (`src/sensor/`):** Ingesta determinista de archivos `.pcap` mediante **Scapy** (`pcap_reader.py`) y captura en tiempo real sobre interfaz de red con **Tshark** (`live_capture.py`).
   * **Extracción de Características (`feature_extractor.py`):** Agregación por ventanas deslizantes de **10 segundos por `src_ip`** calculando 8 métricas de comportamiento (volumen de paquetes/bytes, dispersión de IPs/puertos destino, ratio `TCP SYN/ACK`, tamaño medio de paquete, frecuencia DNS y entropía de Shannon de subdominios).
   * **Detector Híbrido (`src/ml/detector.py` + `rules_engine.py`):** Combina aprendizaje no supervisado (**Isolation Forest**) con 5 firmas deterministas mapeadas a **MITRE ATT&CK** (`T1046`, `T1110`, `T1071.004`, `T1048`, `T1498`).

2. **Capa de Razonamiento Agéntico y Contención Gobernada (PydanticAI):**
   * **Selector Multi-Motor (`src/agents/llm_provider.py`):** Soporta inferencia 100 % soberana en local mediante **Ollama** (`qwen2.5:7b`), despliegue empresarial on-premise con **vLLM**, conexión opcional a **API empresarial** (`enterprise_api`) o modo determinista (`heuristic`).
   * **Worker Autónomo Tier-1 (`autonomous_worker.py` + `triage_agent.py`):** Clasifica severidad, asigna técnica MITRE ATT&CK, contrasta el inventario de activos (`known_devices.json`) y registra propuestas de mitigación en cola `PENDING`.
   * **Sub-Agente Threat Hunter (`hunter_agent.py`):** Correlaciona historial temporal por IP, detecta *beaconing* C2 y reconstruye cadenas de ataque multi-fase.
   * **Gobierno Human-in-the-Loop (`src/enforcement/firewall.py` + `src/ui/app.py`):** Bloquea cualquier acción autónoma sobre infraestructura crítica (`whitelist_ips`) y exige aprobación explícita del operador antes de aplicar reglas de firewall (modo `SIMULATED` por defecto).

---

## 2. Estructura del Repositorio

| Ruta | Responsabilidad |
|---|---|
| `config/settings.yaml` | Parámetros de red, umbrales ML, selector multi-motor LLM, retención RGPD y modo `SIMULATED`. |
| `src/db/` | Esquema SQLite en modo **WAL** (`alerts` y `proposed_actions`) y contratos tipados **Pydantic v2**. |
| `src/sensor/` | Lectura offline `.pcap` (Scapy), captura en vivo (`tshark`) y extractor de 8 features. |
| `src/ml/` | Entrenamiento (`trainer.py`), detector híbrido (`detector.py`) y motor de reglas MITRE (`rules_engine.py`). |
| `src/agents/` | Fábrica multi-motor, herramientas con guardarraíles, triaje Tier-1, copiloto SOC y *Threat Hunter*. |
| `src/enforcement/` | Ejecutor SOAR auditado con doble salvaguarda (`SIMULATED` / `ACTIVE`). |
| `src/ui/app.py` | Consola táctica multi-cliente en **Streamlit** con KPIs, aprobación de bloqueos y exportación ENS. |
| `scripts/` | Generador de `.pcap` reproducible, simulador **Purple Team** y exportador de informes **ENS**. |
| `tests/` | Suite automatizada de **18 tests unitarios y E2E** con `pytest`. |

---

## 3. Instalación y Ejecución Rápida

### Requisitos Previos
* **Python 3.12+** y gestor de paquetes **`uv`**.
* *(Opcional)* **Ollama** ejecutándose en `http://127.0.0.1:11434` con el modelo `qwen2.5:7b` (`ollama pull qwen2.5:7b`), o **vLLM** local.

### Despliegue y Validación

    # 1. Crear entorno virtual e instalar dependencias
    uv venv --python 3.12
    uv sync --extra dev

    # 2. Inicializar base de datos SQLite (WAL), generar tráfico demo y entrenar Isolation Forest
    python -m src.db.database
    python -m scripts.generate_demo_pcap
    python -m src.ml.trainer

    # 3. Ejecutar simulación Purple Team (4 fases MITRE) y generar Informe Ejecutivo ENS
    python -m scripts.purple_team_sim --mode replay
    python -m scripts.export_incident_report

    # 4. Lanzar la Consola Táctica Multi-Cliente en Streamlit
    streamlit run src/ui/app.py

    # 5. Ejecutar toda la batería de pruebas automatizadas (18 tests)
    pytest -v

---

## 4. Alineación Normativa (ENS RD 311/2022 y RGPD)

* **`[op.mon.1]` Detección de intrusiones:** Detección continua híbrida (estadística + firmas MITRE ATT&CK).
* **`[op.mon.2]` Sistema de métricas e indicadores:** Consolidación de severidad, tasa *Zero-Touch Tier-1* y cola de respuesta en SQLite WAL.
* **`[op.exp.8]` Registro de la actividad y control de cambios:** Ningún bloqueo se ejecuta sin firma humana previa (`approval_status='PENDING'`) ni sobre activos en `whitelist_ips`.
* **Privacidad desde el diseño (RGPD):** Procesamiento sobre metadatos agregados de flujo, purga automática por retención configurable e inferencia 100 % local sin fuga de telemetría a terceros.

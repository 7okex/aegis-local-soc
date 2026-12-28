# Guía de Contribución

Gracias por tu interés en mejorar **Aegis Local SOC**.

## Entorno local y tests

1. Crea un entorno virtual con Python 3.12+ e instala dependencias de desarrollo:
   ```bash
   python3 -m venv .venv
   .venv/bin/pip install -e ".[dev]"
   ```
2. Copia las plantillas locales (no las subas al repo si contienen datos de tu red):
   ```bash
   cp config/settings.example.yaml config/settings.yaml
   cp config/known_devices.example.json config/known_devices.json
   ```
3. Genera los datos demo y entrena el modelo base si aún no existen:
   ```bash
   .venv/bin/python -m scripts.generate_demo_pcap
   .venv/bin/python -m src.ml.trainer
   ```
4. Ejecuta la suite antes de abrir un Pull Request:
   ```bash
   .venv/bin/python -m pytest -q
   ```

## Reglas para PRs

- Mantén el funcionamiento **local-first** y compatible con `Ollama`, `vLLM` o modo `heuristic` (sin exigir APIs externas de pago).
- Toda acción sobre firewall debe conservar aprobación humana y validación contra `whitelist_ips`.
- Añade o actualiza tests en `tests/` si modificas reglas de detección (`RULE-001..005`), filtros anti-FP o contratos de SQLite.

# Política de Seguridad

## Uso responsable y modo seguro por defecto

- Aegis Local SOC arranca en `enforcement.mode: "SIMULATED"`. **No ejecutes `ACTIVE`** sin revisar las reglas generadas en un entorno de laboratorio controlado.
- Toda contención SOAR requiere aprobación humana explícita (*Human-in-the-Loop*) y respeta `whitelist_ips` y `trusted: true` en `config/known_devices.json`.
- El enriquecimiento CTI bloquea por diseño direcciones privadas RFC 1918 y *loopback* para evitar fugas de topología interna.
- La telemetría de red se trata como entrada no confiable (`UNTRUSTED_NETWORK_TELEMETRY`) para reducir riesgos de *prompt injection*.

## Qué no debe subirse al repositorio

No incluyas nunca capturas `.pcap`/`.pcapng` reales, bases de datos `data/soc.db`, modelos entrenados con tráfico personal ni `config/known_devices.json` / `config/settings.yaml` con datos de tu red.

## Cómo reportar vulnerabilidades

Abre un *Security Advisory* privado en GitHub (pestaña **Security** -> **Report a vulnerability**) en lugar de un *issue* público, indicando pasos de reproducción e impacto estimado.

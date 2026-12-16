"""Arquitecto Defensivo Multicapa (MITRE ATT&CK -> D3FEND + Firewall CIDR + Kernel Hardening)."""

from __future__ import annotations

import asyncio
from collections import Counter
import ipaddress
import json
import os
from pathlib import Path
import sqlite3
from typing import Any

from pydantic import BaseModel, Field


class DefensePlaybook(BaseModel):
    """Plan estructurado de defensa multicapa generado por el Arquitecto SOC."""

    attack_vector: str = Field(description="Vector de ataque identificado (DDoS, C2, DNS Tunnel, Brute Force, Scan)")
    mitre_attack: str = Field(description="Técnica ofensiva MITRE ATT&CK")
    mitre_d3fend: str = Field(description="Contramedida defensiva oficial MITRE D3FEND")
    scope: str = Field(description="Alcance de contención: SINGLE_HOST, SUBNET_CIDR_24, VOLUMETRIC_SERVICE, EGRESS_POLICY")
    target_cidr: str = Field(description="IP o bloque CIDR /24 objetivo de la mitigación")
    system_vulnerability: str = Field(description="Debilidad estructural del sistema o red que permite el ataque")
    firewall_rules: list[str] = Field(description="Reglas avanzadas de firewall (nftables / iptables hashlimit / ufw / netsh)")
    kernel_hardening: list[str] = Field(description="Parámetros sysctl o bastionado de servicio para cerrar la vulnerabilidad")
    verification_cmd: str = Field(description="Comando para auditar que la mitigación está activa y efectiva")
    architect_rationale: str = Field(description="Justificación técnica de nivel Blue Team / Incident Commander")


def _compute_subnet_context(db_path: str, src_ip: str) -> dict[str, Any]:
    """Analiza si la IP forma parte de un ataque distribuido desde una misma subred /24."""
    try:
        ip_obj = ipaddress.ip_address(src_ip)
        is_private = ip_obj.is_private or ip_obj.is_loopback
        if ip_obj.version == 4:
            net_24 = str(ipaddress.ip_network(f"{src_ip}/24", strict=False))
        else:
            net_24 = str(ipaddress.ip_network(f"{src_ip}/64", strict=False))
    except ValueError:
        return {"is_private": False, "subnet_cidr": src_ip, "peers_in_subnet": 1, "total_recent_sources": 1}

    peers: set[str] = {src_ip}
    all_sources: set[str] = {src_ip}
    if Path(db_path).is_file():
        try:
            with sqlite3.connect(db_path, timeout=5.0) as conn:
                rows = conn.execute(
                    "SELECT DISTINCT src_ip FROM alerts ORDER BY id DESC LIMIT 200"
                ).fetchall()
            target_net = ipaddress.ip_network(net_24, strict=False)
            for (other_ip,) in rows:
                if not other_ip:
                    continue
                all_sources.add(str(other_ip))
                try:
                    if ipaddress.ip_address(str(other_ip)) in target_net:
                        peers.add(str(other_ip))
                except ValueError:
                    continue
        except Exception:
            pass

    return {
        "is_private": is_private,
        "subnet_cidr": net_24,
        "peers_in_subnet": len(peers),
        "total_recent_sources": len(all_sources),
    }


def _build_expert_d3fend_playbook(
    src_ip: str,
    mitre_technique: str,
    features: dict[str, Any],
    subnet_ctx: dict[str, Any],
) -> DefensePlaybook:
    """Motor experto determinista MITRE ATT&CK -> D3FEND sin bloqueos ingenuos de IP única."""
    mitre_up = (mitre_technique or "").upper()
    peers_in_subnet = int(subnet_ctx.get("peers_in_subnet", 1))
    total_sources = int(subnet_ctx.get("total_recent_sources", 1))
    subnet_cidr = str(subnet_ctx.get("subnet_cidr") or src_ip)
    is_private = bool(subnet_ctx.get("is_private", False))

    pkt_count = int(features.get("packet_count", 0))
    syn_ratio = float(features.get("syn_ack_ratio", 0.0))
    dns_ent = float(features.get("max_dns_entropy", features.get("avg_dns_entropy", 0.0)))
    dst_ports = int(features.get("unique_dst_ports", 0))

    # 1. DDoS / SYN Flood / Ataque Volumétrico Distribuido (T1498 / T1499)
    if (
        "T1498" in mitre_up
        or "T1499" in mitre_up
        or total_sources >= 8
        or (pkt_count >= 500 and syn_ratio >= 5.0)
    ):
        target = subnet_cidr if (peers_in_subnet >= 2 and not is_private) else "0.0.0.0/0 (Servicio Expuesto)"
        return DefensePlaybook(
            attack_vector="Volumetric DDoS / TCP SYN Flood",
            mitre_attack="T1498 - Network Denial of Service",
            mitre_d3fend="D3-NTF (Network Traffic Filtering) + D3-SYSM (SYN Cookie Protection)",
            scope="VOLUMETRIC_SERVICE",
            target_cidr=target,
            system_vulnerability=(
                "Cola TCP SYN backlog sin protección contra flood distribuido ni limitación de tasa "
                "por flujo en capa de red (bloquear IPs individuales es ineficaz ante spoofing/botnets)."
            ),
            firewall_rules=[
                "nft add rule inet filter input tcp flags syn limit rate over 50/second burst 100 packets drop",
                "iptables -A INPUT -p tcp --syn -m hashlimit --hashlimit-above 25/sec --hashlimit-burst 50 --hashlimit-mode srcip --hashlimit-name syn_flood -j DROP",
                f"sudo ufw deny from {subnet_cidr} to any comment 'D3FEND-D3-NTF-Subnet-Mitigation'"
                if (peers_in_subnet >= 2 and not is_private)
                else "iptables -A INPUT -m conntrack --ctstate INVALID -j DROP",
            ],
            kernel_hardening=[
                "sysctl -w net.ipv4.tcp_syncookies=1",
                "sysctl -w net.ipv4.tcp_max_syn_backlog=4096",
                "sysctl -w net.ipv4.conf.all.rp_filter=1",
                "sysctl -w net.ipv4.tcp_synack_retries=2",
            ],
            verification_cmd="ss -s && sysctl net.ipv4.tcp_syncookies net.ipv4.conf.all.rp_filter",
            architect_rationale=(
                f"Detectadas {total_sources} fuentes activas (syn_ratio={syn_ratio:.1f}, pkts={pkt_count}). "
                "Se descarta el bloqueo IP-a-IP en favor de SYN Cookies en kernel, filtrado conntrack INVALID, "
                "rate-limiting volumétrico con hashlimit y agregación de subred /24."
            ),
        )

    # 2. Exfiltración / Túnel DNS / DGA (T1071.004 / T1048.003)
    if "T1071.004" in mitre_up or "T1048" in mitre_up or "DNS" in mitre_up or dns_ent >= 3.6:
        return DefensePlaybook(
            attack_vector="DNS Tunneling / DGA Command & Control",
            mitre_attack="T1071.004 / T1048.003 - Exfiltration Over DNS",
            mitre_d3fend="D3-DNSDL (DNS Denylisting) + D3-EAF (Egress Traffic Filtering)",
            scope="EGRESS_POLICY",
            target_cidr=src_ip,
            system_vulnerability=(
                "Resolución DNS saliente directa permitida hacia servidores arbitrarios en Internet "
                "sin inspección de entropía ni política RPZ (Response Policy Zone)."
            ),
            firewall_rules=[
                "sudo ufw allow out to 192.168.1.1 port 53 proto udp comment 'Solo DNS interno autorizado'",
                "sudo ufw deny out 53 comment 'D3FEND-D3-EAF-Bloquear-DNS-Directo-Saliente'",
                f"iptables -I FORWARD -s {src_ip} -p udp --dport 53 -m length --length 120:65535 -j DROP",
            ],
            kernel_hardening=[
                "Configurar RPZ Sinkhole (0.0.0.0) en resolver DNS local para dominios con entropía > 3.6 bits",
                f"Auditar procesos con sockets UDP/53 abiertos en host {src_ip} (lsof -i :53 / Get-NetUDPEndpoint)",
            ],
            verification_cmd="sudo ufw status numbered | grep 53",
            architect_rationale=(
                f"Entropía DNS elevada ({dns_ent:.2f} bits) desde {src_ip}. En lugar de aislar ciegamente el host, "
                "se corta el canal encubierto bloqueando DNS saliente directo fuera del resolver interno y "
                "descartando paquetes DNS de payload largo típicos de túneles."
            ),
        )

    # 3. Fuerza Bruta / Credential Stuffing (T1110)
    if "T1110" in mitre_up or "BRUTE" in mitre_up:
        effective_target = subnet_cidr if (peers_in_subnet >= 2 and not is_private) else src_ip
        return DefensePlaybook(
            attack_vector="Credential Brute Force / Distributed Auth Attack",
            mitre_attack="T1110 - Brute Force",
            mitre_d3fend="D3-AL (Account Locking) + D3-ITF (Inbound Traffic Filtering)",
            scope="SUBNET_CIDR_24" if peers_in_subnet >= 2 else "SINGLE_HOST",
            target_cidr=effective_target,
            system_vulnerability=(
                "Servicios de autenticación expuestos sin ventana deslizante de tasa de conexión "
                "ni restricción de autenticación por clave pública."
            ),
            firewall_rules=[
                f"sudo ufw deny from {effective_target} to any comment 'D3FEND-D3-ITF-BruteForce-Block'",
                "iptables -A INPUT -p tcp -m multiport --dports 22,3389,445 -m conntrack --ctstate NEW -m recent --set",
                "iptables -A INPUT -p tcp -m multiport --dports 22,3389,445 -m conntrack --ctstate NEW -m recent --update --seconds 60 --hitcount 5 -j DROP",
            ],
            kernel_hardening=[
                "sshd_config: PasswordAuthentication no | MaxAuthTries 3 | PermitRootLogin no",
                "Activar Fail2Ban con bantime=3600 y findtime=300 para servicios expuestos",
            ],
            verification_cmd="sudo iptables -L INPUT -n -v | grep multiport",
            architect_rationale=(
                f"Detectado patrón de fuerza bruta desde {effective_target} ({peers_in_subnet} hosts en subred). "
                "Se aplica bloqueo por bloque CIDR cuando hay múltiples orígenes y rate-limit conntrack en puertos críticos."
            ),
        )

    # 4. C2 Beaconing / Escaneo de Reconocimiento (T1071.001 / T1046)
    effective_target = subnet_cidr if (peers_in_subnet >= 2 and not is_private) else src_ip
    return DefensePlaybook(
        attack_vector="C2 Beaconing / Active Network Reconnaissance",
        mitre_attack=mitre_technique or "T1071.001 / T1046 - C2 & Service Discovery",
        mitre_d3fend="D3-SPP (System Port Hardening) + D3-NTF (Network Traffic Filtering)",
        scope="SUBNET_CIDR_24" if peers_in_subnet >= 2 else "SINGLE_HOST",
        target_cidr=effective_target,
        system_vulnerability=(
            "Puertos internos accesibles sin segmentación lateral ni filtrado de estados TCP anómalos "
            "(XMAS/NULL/SYN-scan) o tráfico saliente C2 sin inspección."
        ),
        firewall_rules=[
            f"sudo ufw deny from {effective_target} to any comment 'D3FEND-D3-NTF-C2-Recon-Block'",
            "iptables -A INPUT -p tcp --tcp-flags ALL NONE -j DROP",
            "iptables -A INPUT -p tcp --tcp-flags ALL ALL -j DROP",
            f'netsh advfirewall firewall add rule name="AEGIS_D3FEND_{effective_target}" dir=in action=block remoteip={effective_target}',
        ],
        kernel_hardening=[
            "Aplicar política por defecto 'ufw default deny incoming' y cerrar puertos sin servicio activo",
            "Habilitar logging de paquetes descartados: sysctl -w net.ipv4.conf.all.log_martians=1",
        ],
        verification_cmd="sudo ufw status verbose",
        architect_rationale=(
            f"Actividad sospechosa ({dst_ports} puertos sondeados / patrón C2) asociada a {effective_target}. "
            "Se combina aislamiento del bloque origen, descarte de flags TCP malformados y cierre de superficie."
        ),
    )


async def _run_llm_architect(
    src_ip: str,
    mitre_technique: str,
    features: dict[str, Any],
    subnet_ctx: dict[str, Any],
    baseline: DefensePlaybook,
) -> DefensePlaybook | None:
    """Invoca al LLM local (Ollama / OpenAI-compatible) para refinar el playbook defensivo."""
    provider = os.getenv("SOC_LLM_PROVIDER", "ollama").strip().lower()
    if provider == "heuristic":
        return None

    try:
        from pydantic_ai import Agent
        from src.agents.llm_provider import resolve_pydantic_ai_model

        model = resolve_pydantic_ai_model()
        architect_agent = Agent(
            model,
            output_type=DefensePlaybook,
            system_prompt=(
                "Eres un Arquitecto Senior de Ciberseguridad Defensiva (Blue Team / Incident Commander). "
                "NUNCA propongas bloqueos simplistas de una sola IP cuando el ataque sea volumétrico (DDoS) "
                "o provenga de múltiples nodos de una subred /24. Diseña siempre una respuesta profesional "
                "en 3 niveles: (1) Reglas avanzadas de firewall (CIDR /24, nftables/iptables hashlimit, egress DNS), "
                "(2) Hardening de kernel sysctl o configuración de servicio para cerrar la vulnerabilidad raíz, y "
                "(3) Mapeo oficial MITRE D3FEND y comando de verificación."
            ),
        )
        prompt = (
            f"Diseña el playbook de contención multicapa para:\n"
            f"- IP Origen: {src_ip}\n"
            f"- Contexto Subred: {json.dumps(subnet_ctx)}\n"
            f"- Técnica MITRE ATT&CK: {mitre_technique}\n"
            f"- Métricas de Telemetría: {json.dumps(features)}\n"
            f"- Referencia Base D3FEND: {baseline.mitre_d3fend}"
        )
        res = await asyncio.wait_for(architect_agent.run(prompt), timeout=8.0)
        return res.output
    except Exception:
        return None


def generate_adaptive_defense_playbook(
    src_ip: str,
    mitre_technique: str = "T1046 - Network Service Discovery",
    features: dict[str, Any] | None = None,
    db_path: str = "data/soc.db",
    use_llm: bool = True,
) -> DefensePlaybook:
    """Genera un playbook defensivo multicapa (LLM si está disponible, con respaldo experto D3FEND)."""
    feats = features or {}
    subnet_ctx = _compute_subnet_context(db_path=db_path, src_ip=src_ip)
    baseline = _build_expert_d3fend_playbook(
        src_ip=src_ip,
        mitre_technique=mitre_technique,
        features=feats,
        subnet_ctx=subnet_ctx,
    )
    if not use_llm:
        return baseline

    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None

    if loop is None:
        llm_plan = asyncio.run(
            _run_llm_architect(src_ip, mitre_technique, feats, subnet_ctx, baseline)
        )
        if llm_plan is not None:
            return llm_plan

    return baseline


def format_playbook_for_soar(playbook: DefensePlaybook) -> tuple[str, str]:
    """Formatea (command_preview, rationale) para la tabla proposed_actions y la consola HUD."""
    fw_block = " && ".join(playbook.firewall_rules[:2])
    full_rationale = (
        f"[{playbook.mitre_attack} -> {playbook.mitre_d3fend}] "
        f"Alcance: {playbook.scope} ({playbook.target_cidr}) | "
        f"Vulnerabilidad: {playbook.system_vulnerability} | "
        f"Hardening: {'; '.join(playbook.kernel_hardening)} | "
        f"Verificación: {playbook.verification_cmd} | "
        f"Análisis: {playbook.architect_rationale}"
    )
    return fw_block, full_rationale

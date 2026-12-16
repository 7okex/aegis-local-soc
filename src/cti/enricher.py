"""Motor de Enriquecimiento CTI con Cach? Local SQLite y Filtro de Privacidad RFC 1918."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import ipaddress
import json
import os
from pathlib import Path
import sqlite3
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_FEEDS: dict[str, str] = {
    "feodo_tracker_c2": "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
    "spamhaus_drop": "https://www.spamhaus.org/drop/drop.txt",
}


def is_public_routable_ip(ip_str: str) -> bool:
    """Devuelve True solo si es una IP p?blica enrutable (nunca RFC1918, loopback ni reservada)."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    return bool(
        ip_obj.is_global
        and not ip_obj.is_private
        and not ip_obj.is_loopback
        and not ip_obj.is_link_local
        and not ip_obj.is_multicast
        and not ip_obj.is_reserved
    )


def ensure_cti_schema(db_path: str = "data/soc.db") -> None:
    """Crea la tabla de indicadores CTI en SQLite si no existe."""
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS cti_indicators (
                indicator TEXT PRIMARY KEY,
                indicator_type TEXT NOT NULL DEFAULT 'ip',
                source TEXT NOT NULL,
                confidence_score INTEGER NOT NULL DEFAULT 50,
                tags TEXT NOT NULL DEFAULT '',
                raw_json TEXT NOT NULL DEFAULT '{}',
                updated_at TEXT NOT NULL
            );
            """
        )
        conn.commit()


def upsert_cti_indicator(
    db_path: str,
    indicator: str,
    source: str,
    confidence_score: int,
    tags: list[str] | str = "",
    raw_payload: dict[str, Any] | None = None,
) -> None:
    """Inserta o actualiza un indicador de amenaza en la cach? local."""
    ensure_cti_schema(db_path)
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    tags_str = ",".join(tags) if isinstance(tags, list) else str(tags)
    raw_str = json.dumps(raw_payload or {}, ensure_ascii=False)

    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO cti_indicators (
                indicator, indicator_type, source, confidence_score, tags, raw_json, updated_at
            ) VALUES (?, 'ip', ?, ?, ?, ?, ?)
            ON CONFLICT(indicator) DO UPDATE SET
                source = excluded.source,
                confidence_score = MAX(cti_indicators.confidence_score, excluded.confidence_score),
                tags = excluded.tags,
                raw_json = excluded.raw_json,
                updated_at = excluded.updated_at;
            """,
            (indicator.strip(), source, int(confidence_score), tags_str, raw_str, now_iso),
        )
        conn.commit()


def parse_feed_ips(raw_text: str) -> list[str]:
    """Extrae IPs p?blicas v?lidas desde listas de texto plano o CIDR (ignorando comentarios)."""
    found: list[str] = []
    for line in raw_text.splitlines():
        clean = line.split("#", 1)[0].split(";", 1)[0].strip()
        if not clean:
            continue
        candidate = clean.split()[0]
        if "/" in candidate:
            try:
                net = ipaddress.ip_network(candidate, strict=False)
                first_ip = str(net.network_address)
                if is_public_routable_ip(first_ip):
                    found.append(first_ip)
            except ValueError:
                continue
        elif is_public_routable_ip(candidate):
            found.append(candidate)
    return list(dict.fromkeys(found))


def sync_osint_feeds(
    db_path: str = "data/soc.db",
    feeds: dict[str, str] | None = None,
    timeout_sec: float = 8.0,
) -> dict[str, Any]:
    """Descarga feeds OSINT p?blicos y los guarda en cach? SQLite local."""
    ensure_cti_schema(db_path)
    active_feeds = feeds or DEFAULT_FEEDS
    stats: dict[str, Any] = {"sources": {}, "total_synced": 0, "errors": []}

    for source_name, url in active_feeds.items():
        try:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "Aegis-Local-SOC/2.0 (CTI-Sync)"},
            )
            with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
                body = resp.read().decode("utf-8", errors="replace")
            ips = parse_feed_ips(body)
            for ip_val in ips:
                upsert_cti_indicator(
                    db_path=db_path,
                    indicator=ip_val,
                    source=source_name,
                    confidence_score=90,
                    tags=["osint_blocklist", source_name],
                )
            stats["sources"][source_name] = len(ips)
            stats["total_synced"] += len(ips)
        except Exception as exc:
            stats["errors"].append(f"{source_name}: {exc}")

    return stats


def _query_abuseipdb(ip_str: str, api_key: str, timeout_sec: float = 6.0) -> dict[str, Any] | None:
    """Consulta AbuseIPDB v2 exclusivamente para IPs p?blicas."""
    if not api_key or not is_public_routable_ip(ip_str):
        return None
    query = urllib.parse.urlencode({"ipAddress": ip_str, "maxAgeInDays": 90})
    url = f"https://api.abuseipdb.com/api/v2/check?{query}"
    req = urllib.request.Request(
        url,
        headers={
            "Key": api_key,
            "Accept": "application/json",
            "User-Agent": "Aegis-Local-SOC/2.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace")).get("data", {})
        score = int(data.get("abuseConfidenceScore", 0))
        country = str(data.get("countryCode") or "UNKNOWN")
        isp = str(data.get("isp") or "UNKNOWN")
        return {
            "source": "abuseipdb",
            "confidence_score": score,
            "tags": [f"country:{country}", f"isp:{isp}"],
            "raw": data,
        }
    except (urllib.error.URLError, TimeoutError, ValueError, KeyError):
        return None


def enrich_ip(
    ip_str: str,
    db_path: str = "data/soc.db",
    cache_ttl_hours: int = 24,
    allow_external_lookup: bool = True,
) -> dict[str, Any]:
    """Eval?a la reputaci?n CTI de una IP respetando privacidad RFC 1918 y cach? local."""
    clean_ip = ip_str.strip()
    ensure_cti_schema(db_path)

    # 1. Protecci?n de privacidad: nunca consultar IPs internas
    if not is_public_routable_ip(clean_ip):
        return {
            "ip": clean_ip,
            "scope": "INTERNAL_PRIVATE",
            "malicious": False,
            "confidence_score": 0,
            "source": "privacy_guard_rfc1918",
            "tags": ["internal_network", "zero_external_leak"],
            "cached": True,
        }

    # 2. Consulta en cach? SQLite local
    cutoff = datetime.now(timezone.utc) - timedelta(hours=cache_ttl_hours)
    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT * FROM cti_indicators WHERE indicator = ?",
            (clean_ip,),
        ).fetchone()

    if row is not None:
        try:
            updated_dt = datetime.strptime(row["updated_at"], "%Y-%m-%dT%H:%M:%SZ").replace(
                tzinfo=timezone.utc
            )
        except ValueError:
            updated_dt = datetime.now(timezone.utc)
        if updated_dt >= cutoff:
            score = int(row["confidence_score"])
            return {
                "ip": clean_ip,
                "scope": "PUBLIC_ROUTABLE",
                "malicious": score >= 70,
                "confidence_score": score,
                "source": str(row["source"]),
                "tags": [t for t in str(row["tags"]).split(",") if t],
                "cached": True,
            }

    # 3. Consulta externa opcional (si hay API key en entorno y est? habilitada)
    api_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    if allow_external_lookup and api_key:
        ext = _query_abuseipdb(clean_ip, api_key)
        if ext is not None:
            upsert_cti_indicator(
                db_path=db_path,
                indicator=clean_ip,
                source=ext["source"],
                confidence_score=ext["confidence_score"],
                tags=ext["tags"],
                raw_payload=ext["raw"],
            )
            score = int(ext["confidence_score"])
            return {
                "ip": clean_ip,
                "scope": "PUBLIC_ROUTABLE",
                "malicious": score >= 70,
                "confidence_score": score,
                "source": ext["source"],
                "tags": ext["tags"],
                "cached": False,
            }

    return {
        "ip": clean_ip,
        "scope": "PUBLIC_ROUTABLE",
        "malicious": False,
        "confidence_score": 0,
        "source": "local_cache_clean",
        "tags": [],
        "cached": True,
    }

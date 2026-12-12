"""Regionen-Auflösung für MeshCore-Transport-Codes.

Verifiziert 11.12.2026 gegen Live-Daten (3/3 Testvektoren; KONTEXT.md 4.7):

    key  = SHA256("#" + regionsname)[:16]        # Firmware TransportKey
    code = HMAC-SHA256(key, payload_type || payload)[:2]   # uint16 LE

Sonderfälle: 0x0000 -> 0x0001, 0xFFFF -> 0xFFFE (reservierte Werte).

Der Code hängt vom Payload ab -> es gibt KEINE Rückwärtstabelle:
Auflösung = für jeden bekannten Regionnamen neu berechnen und vergleichen.
Quelle der Formel: RemoteTerm app/region_resolver.py (Referenz:
Firmware src/helpers/TransportKeyStore.cpp).

Bekannte Regionen (u. a. aus HeinrHertzs neighbor_scopes):
    de, de-bw, de-bw-ka, de-bw-pf, de-rp, de-sued, nordbaden, pamina,
    upper-rhine, rhein-neckar
Achtung: Regionsnamen sind case-sensitive (Konvention: kleingeschrieben).
"""
from __future__ import annotations

import hashlib
import hmac

DEFAULT_REGIONS = [
    "de", "de-bw", "de-bw-ka", "de-bw-pf", "de-rp", "de-sued",
    "nordbaden", "pamina", "upper-rhine", "rhein-neckar",
]


def normalize_region_name(region: str) -> str:
    """'#de-bw-ka' bleibt, 'de-bw-ka' -> '#de-bw-ka'. Case unverändert
    (Hashes case-sensitive)."""
    n = (region or "").strip()
    if not n:
        return ""
    if not n.startswith("#"):
        n = "#" + n
    return n


def region_key16(region: str) -> bytes | None:
    n = normalize_region_name(region)
    if not n:
        return None
    return hashlib.sha256(n.encode("utf-8")).digest()[:16]


def compute_transport_code(region: str, payload_type: int, payload: bytes) -> int | None:
    """Berechnet den Transport-Code, den `region` für diesen Payload erzeugen
    würde (uint16 LE, mit Reservwert-Anpassung)."""
    key = region_key16(region)
    if key is None:
        return None
    digest = hmac.new(key, bytes([payload_type & 0xFF]) + payload, hashlib.sha256).digest()
    code = int.from_bytes(digest[:2], "little")
    if code == 0:
        code = 1
    elif code == 0xFFFF:
        code = 0xFFFE
    return code


def resolve_region(
    payload_type: int,
    payload: bytes,
    transport_code: int,
    region_names,
) -> str | None:
    """Erster Regionname, dessen berechneter Code == transport_code ist,
    sonst None (unbekannte/other Region)."""
    for name in region_names:
        if not name:
            continue
        if compute_transport_code(name, payload_type, payload) == transport_code:
            return name
    return None
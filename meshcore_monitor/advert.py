"""MeshCore-ADVERT-Payload-Parser.

Spezifikation Abschnitt 05, gegengeprüft an Live-Daten (11.12.2026: das
STKU-Advert-Payload beginnt mit dessen Public-Key aus der Open_Hop-DB;
Längen-Rechung 122 = 100 + flags(1)+lat(4)+lon(4)+name(13) passt exakt).

Layout::

    [pub_key(32)] [timestamp(4, uint32_le)] [signature(64)] [app_data(0..32)?]

    app_data::

        [flags(1)] [lat(4, int32_le, /1e6)?] [lon(4, int32_le, /1e6)?]
        [feat1(2, uint16_le)?] [feat2(2, uint16_le)?] [name(UTF-8, Rest)?]

        flags: bit7=has_name, bit6=has_feat2, bit5=has_feat1,
               bit4=has_loc, bits0-3 = Node-Typ
        Node-Typen: 0=None, 1=Chat, 2=Repeater, 3=Room, 4=Sensor

Hinweis: Die Ed25519-Signatur wird NICHT verifiziert (observer-Toleranz;
Verifikation als optionales Feature später möglich). Pfad-Hashes sind
Präfixe des Public-Keys (hash1/hash2/hash3).
"""
from __future__ import annotations

from dataclasses import dataclass

NODE_TYPE_NAMES = {0: "None", 1: "Chat", 2: "Repeater", 3: "Room", 4: "Sensor"}
MIN_ADVERT_LEN = 100
MAX_APP_DATA = 32


@dataclass
class Advert:
    valid: bool
    error: str | None = None
    pubkey: bytes = b""
    timestamp: int = 0
    signature: bytes = b""
    app_data: bytes = b""
    node_type: int | None = None
    node_type_name: str | None = None
    latitude: float | None = None
    longitude: float | None = None
    feat1: int | None = None
    feat2: int | None = None
    name: str | None = None

    @property
    def pubkey_hex(self) -> str:
        return self.pubkey.hex()

    @property
    def hash1(self) -> int | None:
        return self.pubkey[0] if self.pubkey else None

    @property
    def hash2(self) -> str:
        return self.pubkey[:2].hex() if len(self.pubkey) >= 2 else ""

    @property
    def hash3(self) -> str:
        return self.pubkey[:3].hex() if len(self.pubkey) >= 3 else ""


def parse_advert(payload: bytes) -> Advert:
    """Parst das ADVERT-Payload (ohne Signatur-Verifikation)."""
    if len(payload) < MIN_ADVERT_LEN:
        return Advert(False, error=f"advert zu kurz ({len(payload)} < {MIN_ADVERT_LEN})")

    adv = Advert(
        True,
        pubkey=payload[0:32],
        timestamp=int.from_bytes(payload[32:36], "little"),
        signature=payload[36:100],
    )

    app = payload[100:]
    if len(app) > MAX_APP_DATA:
        app = app[:MAX_APP_DATA]
    adv.app_data = app
    if not app:
        return adv

    flags = app[0]
    adv.node_type = flags & 0x0F
    adv.node_type_name = NODE_TYPE_NAMES.get(adv.node_type, f"UNKNOWN({adv.node_type})")

    i = 1
    if flags & 0x10:  # hat Standort
        if i + 8 > len(app):
            return adv  # abgeschnitten — Kernfelder behalten
        adv.latitude = int.from_bytes(app[i:i + 4], "little", signed=True) / 1e6
        adv.longitude = int.from_bytes(app[i + 4:i + 8], "little", signed=True) / 1e6
        i += 8
    if flags & 0x20:  # feat1
        if i + 2 <= len(app):
            adv.feat1 = int.from_bytes(app[i:i + 2], "little")
            i += 2
    if flags & 0x40:  # feat2
        if i + 2 <= len(app):
            adv.feat2 = int.from_bytes(app[i:i + 2], "little")
            i += 2
    if flags & 0x80:  # Name
        adv.name = app[i:].decode("utf-8", errors="replace")

    return adv
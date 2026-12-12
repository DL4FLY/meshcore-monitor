"""MeshCore-Paket-Decoder.

Alle Regeln in diesem Modul wurden am 11.12.2026 gegen Live-Daten verifiziert
(MeshCore-Netz Karlsruhe, Observer DB0HHS; siehe KONTEXT.md Abschnitt 4.7).
Die inoffizielle meshcore-spec (swaits.github.io) ist an zwei Stellen falsch
(Kanal-Hash-Ableitung und MAC-Schlüssellänge) — hier gilt das verifizierte
Firmware-Verhalten.

Wire-Format::

    [header(1)] [transport_codes(4)?] [path_len(1)] [path(nc*hs)] [payload(1..184)]

    header       = (version << 6) | (payload_type << 2) | route_type
    route_type   = header & 0x03  (0=TRANSPORT_FLOOD*, 1=FLOOD, 2=DIRECT,
                                   3=TRANSPORT_DIRECT*;  * = 4 tc-Bytes vorhanden)
    payload_type = (header >> 2) & 0x0F
    path_len     = ((hash_size-1) << 6) | hash_count
                   hash_size = (b >> 6) + 1  (1..3; Code 3 = ungültig)
    transport_codes (nur bei route 0/3):
        code1 = uint16_LE(b[1:3])   # Regional-Transport-Code
        code2 = uint16_LE(b[3:5])   # i. d. R. 0

Payload-Strukturen:
    GRP_TXT (5) / GRP_DATA (6)::

        [channel_hash(1)][MAC(2)][ciphertext(N*16)]
        channel_hash = SHA256(key16)[0], MAC = HMAC-SHA256(key16, ct)[:2]

    REQUEST (0) / RESPONSE (1) / TXT_MSG (2)::

        [dest_hash(1)][src_hash(1)][MAC(2)][ciphertext(N*16)]

Verifizierte Testvektoren: tests/vectors.json (generiert von der Pi aus
Open_Hop- und RemoteTerm-DBs, read-only).
"""
from __future__ import annotations

from dataclasses import dataclass, field

MAX_PACKET_PAYLOAD = 184
MAX_PATH_BYTES = 64
MAX_FRAME = 255  # KISS/LoRa MTU

ROUTE_NAMES = {0: "TRANSPORT_FLOOD", 1: "FLOOD", 2: "DIRECT", 3: "TRANSPORT_DIRECT"}

PAYLOAD_TYPE_NAMES = {
    0: "REQ",
    1: "RESPONSE",
    2: "TXT_MSG",
    3: "ACK",
    4: "ADVERT",
    5: "GRP_TXT",
    6: "GRP_DATA",
    7: "ANON_REQ",
    8: "PATH",
    9: "TRACE",
    10: "MULTIPART",
    11: "CONTROL",
    15: "RAW_CUSTOM",
}

#: Payload-Typen mit Kanal-Struktur [channel_hash][MAC][ct]
PAYLOAD_TYPES_GROUP = (5, 6)
#: Payload-Typen mit [dest_hash][src_hash][MAC][ct]
PAYLOAD_TYPES_ENCRYPTED = (0, 1, 2)


@dataclass
class DecodedPacket:
    """Ergebnis der Packet-Dekodierung (bewusst tolerant: Unklarheiten als
    Flags/Felder, nicht als Exceptions — der Observer soll nichts verwerfen)."""

    raw: bytes
    valid: bool
    error: str | None = None
    header: int = 0
    version: int = 0
    payload_type: int = 0
    route_type: int = 0
    transport_code1: int | None = None  # uint16_LE aus tc[0:2] (Regional-Code)
    transport_code2: int | None = None  # uint16_LE aus tc[2:4] (i. d. R. 0)
    hash_size: int = 1
    hash_count: int = 0
    path: list[bytes] = field(default_factory=list)
    payload: bytes = b""
    # GRP_TXT / GRP_DATA:
    channel_hash: int | None = None
    channel_mac: bytes | None = None
    ciphertext: bytes | None = None
    # REQ / RESPONSE / TXT_MSG:
    dest_hash: int | None = None
    src_hash: int | None = None
    msg_mac: bytes | None = None

    @property
    def payload_type_name(self) -> str:
        return PAYLOAD_TYPE_NAMES.get(self.payload_type, f"UNKNOWN({self.payload_type})")

    @property
    def route_name(self) -> str:
        return ROUTE_NAMES.get(self.route_type, f"UNKNOWN({self.route_type})")

    @property
    def path_hex(self) -> list[str]:
        """Pfade als Hex-Strings (Repeater-Kette, flood: Anhang-Reihenfolge)."""
        return [p.hex() for p in self.path]

    @property
    def hops(self) -> int:
        """Anzahl Repeater im Pfad (0 = direkt gehört)."""
        return self.hash_count

    @property
    def ct_aligned(self) -> bool:
        """Ciphertext-Länge ein Vielfaches von 16 (AES-Block) — Struktursignal."""
        return self.ciphertext is not None and len(self.ciphertext) % 16 == 0


def decode(raw: bytes | str) -> DecodedPacket:
    """Dekodiert ein MeshCore-Rohpaket (bytes oder Hex-String)."""
    if isinstance(raw, str):
        try:
            raw = bytes.fromhex(raw)
        except ValueError as exc:
            return DecodedPacket(b"", False, error=f"ungültiges Hex: {exc}")

    n = len(raw)
    if n < 1:
        return DecodedPacket(raw, False, error="leeres Paket")
    if n > MAX_FRAME:
        return DecodedPacket(raw, False, error=f"Paket > {MAX_FRAME} Bytes")

    header = raw[0]
    route = header & 0x03
    ptype = (header >> 2) & 0xF
    version = (header >> 6) & 0x03
    if version != 0:
        return DecodedPacket(raw, False, error=f"unbekannte Protokollversion {version}")

    has_tc = route in (0, 3)
    min_len = 7 if has_tc else 3
    if n < min_len:
        return DecodedPacket(raw, False, error=f"zu kurz für Route {route} (< {min_len} Bytes)")

    tc1 = tc2 = None
    i = 1
    if has_tc:
        tc1 = int.from_bytes(raw[1:3], "little")
        tc2 = int.from_bytes(raw[3:5], "little")
        i = 5

    pl = raw[i]
    hash_size = (pl >> 6) + 1
    hash_count = pl & 0x3F
    if hash_size == 4:
        return DecodedPacket(raw, False, error="invalid path hash size code 3")
    path_bytes = hash_count * hash_size
    if path_bytes > MAX_PATH_BYTES:
        return DecodedPacket(raw, False, error="path exceeds MAX_PATH_SIZE")

    path_start = i + 1
    path_end = path_start + path_bytes
    if path_end + 1 > n:
        return DecodedPacket(raw, False, error="path overruns packet")

    payload = raw[path_end:]
    if len(payload) > MAX_PACKET_PAYLOAD:
        return DecodedPacket(raw, False, error=f"payload zu groß ({len(payload)})")

    path = [
        raw[path_start + k * hash_size: path_start + (k + 1) * hash_size]
        for k in range(hash_count)
    ]

    dp = DecodedPacket(
        raw=raw, valid=True, header=header, version=version,
        payload_type=ptype, route_type=route,
        transport_code1=tc1, transport_code2=tc2,
        hash_size=hash_size, hash_count=hash_count,
        path=path, payload=payload,
    )

    if ptype in PAYLOAD_TYPES_GROUP and len(payload) >= 3:
        dp.channel_hash = payload[0]
        dp.channel_mac = payload[1:3]
        dp.ciphertext = payload[3:]
    elif ptype in PAYLOAD_TYPES_ENCRYPTED and len(payload) >= 4:
        dp.dest_hash = payload[0]
        dp.src_hash = payload[1]
        dp.msg_mac = payload[2:4]
        dp.ciphertext = payload[4:]

    return dp
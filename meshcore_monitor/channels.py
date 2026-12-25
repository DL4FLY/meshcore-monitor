"""Kanal-Key/-Hash-Ableitung und Kanal-Namenszuordnung.

Verifiziert 11.12.2026 (7/7 Kanäle, MAC-Checks 80/80 je Kanal; KONTEXT.md 4.7):

* Hashtag-Kanal:   key32 = SHA256(name), key16 = key32[:16]  (AES-128-Key)
* On-Air-Hash:     channel_hash = SHA256(key16)[0]   (1 Byte im Paket)
* Kanal-MAC:       HMAC-SHA256(key16, ciphertext)[:2]
* Nicht-Hashtag:   key16 ist statisch/privat (Public = Firmware-Konstante
                   8b3387e9c5cdea6ac9e5edbaa115cd72; Katalog: base64)

WICHTIG: 1-Byte-Hashes kollidieren massenhaft (~12 Katalog-Namen pro Byte,
3252 Kanäle im Community-Katalog). Beobachtet: 0x5A = #karlsruhe + #mowas-ka,
0xD8 = #repeater-admin-ka + #remoteterm, 0x99 = #ettlingen +
#infra-alert-karlsruhe. Ein Paket gehört genau dem Kanal dessen Key die MAC
verifiziert — bei Kollision beide Key-Kandidaten probieren.

Namen sind case-sensitive (Konvention: alles kleingeschrieben, '#' davor,
keine Umlaute/Leerzeichen).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
from pathlib import Path


def normalize_hashtag_name(name: str) -> str:
    """'#karlsruhe' bleibt, 'karlsruhe' -> '#karlsruhe'. Case wird NICHT
    geändert (Hashes sind case-sensitive)."""
    n = (name or "").strip()
    if not n:
        return ""
    if not n.startswith("#"):
        n = "#" + n
    return n


def hashtag_key16(name: str) -> bytes:
    """16-Byte-Kanal-Key eines Hashtag-Kanals = SHA256(name)[:16]."""
    return hashlib.sha256(normalize_hashtag_name(name).encode("utf-8")).digest()[:16]


def channel_hash_from_key16(key16: bytes) -> int:
    """On-Air-Hash-Byte aus dem 16-Byte-Key: SHA256(key16)[0]."""
    return hashlib.sha256(key16).digest()[0]


def channel_hash(name: str) -> int:
    """On-Air-Hash-Byte eines Hashtag-Kanals (Name -> Key -> Hash)."""
    return channel_hash_from_key16(hashtag_key16(name))


def parse_channel_hash(value: str | None) -> int | None:
    """Kanal-Hash-Filter: Hex ('62', '0x62') → Integer.

    Alle Templates/Links erzeugen `%02x` (Hex). Reine-Ziffern-Hashes
    wie 0x62 (#wetter) oder 0x81 (#wardriving) dürfen deshalb NICHT
    als Dezimalzahl gelesen werden — sonst landet man auf einem ganz
    anderen Hash (bzw. 0 Treffern)."""
    if value is None:
        return None
    v = str(value).strip().lower()
    if not v:
        return None
    if v.startswith("0x"):
        v = v[2:]
    try:
        n = int(v, 16)
    except ValueError:
        return None
    return n if 0 <= n <= 255 else None


def verify_channel_mac(key16: bytes, mac: bytes, ciphertext: bytes) -> bool:
    """MAC-Verifikation: HMAC-SHA256(key16, ct)[:2] == mac."""
    return hmac.new(key16, ciphertext, hashlib.sha256).digest()[:2] == mac


def build_key_candidates(names, public_key16: bytes | None = None,
                         static=None) -> dict:
    """On-Air-Hash-Byte -> Liste von (Kanalname, key16).

    Enthält nur Kanäle mit *bekanntem* Key (so löst es auch der
    Companion/MeshCore-Client die Hash-Kollisionen auf — per MAC-Beweis):
      names:    Hashtag-Namen (Key = SHA256(name)[:16])
      public:   Public-Statisch-Key (Firmware-Konstante)
      static:   {Name: key} — private Kanal-Keys (hex-String oder bytes;
                32-Byte-Keys werden auf die ersten 16 Bytes gekürzt)
    """
    out: dict[int, list[tuple[str, bytes]]] = {}
    for n in names or []:
        if n.startswith("#"):
            k = hashtag_key16(n)
            out.setdefault(channel_hash_from_key16(k), []).append((n, k))
    if public_key16:
        out.setdefault(channel_hash_from_key16(public_key16), []).append(
            ("Public", public_key16))
    for n, k in (static or {}).items():
        if isinstance(k, str):
            try:
                k = bytes.fromhex(k)
            except ValueError:
                continue
        if len(k) in (16, 32):
            k16 = k[:16]
            out.setdefault(channel_hash_from_key16(k16), []).append((n, k16))
    return out


def resolve_channel_by_mac(candidates, mac: bytes, ciphertext: bytes) -> str | None:
    """Exakte Kanal-Zuordnung per MAC unter den Key-Kandidaten desselben
    Hash-Bytes. None = kein bekannter Key passt (fremder/unbekannter Kanal)."""
    for name, k in candidates:
        if verify_channel_mac(k, mac, ciphertext):
            return name
    return None


def decrypt_ciphertext(key16: bytes, ciphertext: bytes) -> bytes:
    """AES-128-ECB-Decrypt (benötigt pycryptodome — nur für das optionale
    Entschlüsselungs-Feature, Default aus)."""
    from Crypto.Cipher import AES  # bewusster Local-Import (optionale Dependency)

    return AES.new(key16, AES.MODE_ECB).decrypt(ciphertext)


def load_catalog(path: str | Path) -> dict[int, list[tuple[str, str]]]:
    """Lädt den Community-Katalog (channels-unique.json, CC0).

    Gibt zurück: channel_hash-Byte -> Liste von (Kanalname, Beschreibung).
    Hashtag-Kanäle: Key aus Name abgeleitet. Nicht-Hashtag: base64-Key (16 B).
    """
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    out: dict[int, list[tuple[str, str]]] = {}
    for entry in data.get("channels", []):
        name = (entry.get("channel") or "").strip()
        if not name:
            continue
        desc = entry.get("description") or ""
        key16 = None
        if name.startswith("#"):
            key16 = hashtag_key16(name)
        elif entry.get("key"):
            try:
                raw_key = base64.b64decode(entry["key"])
            except Exception:
                raw_key = b""
            if len(raw_key) == 16:
                key16 = raw_key
        if key16 is None:
            continue
        out.setdefault(channel_hash_from_key16(key16), []).append((name, desc))
    return out
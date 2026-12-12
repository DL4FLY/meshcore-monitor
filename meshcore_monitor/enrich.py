"""Backfill: nachträgliche MAC-Auflösung gespeicherter GRP-Pakete.

Rohpakete sind in der DB → Kanal-Zuordnung ist jederzeit nachholbar, auch
für Daten, die eingesammelt wurden, bevor die MAC-Auflösung aktiv war.
Kein Entschlüsselen — nur HMAC-Vergleich (Kanal-Zugehörigkeit = Metadatum).

Verwendung auf dem Pi::

    python3 -m meshcore_monitor.enrich --config config.yaml
"""
from __future__ import annotations

import argparse
import json
import logging

from . import channels as ch
from .decoder import PAYLOAD_TYPES_GROUP
from .db import MonitorDB
from .ingest import Ingest, load_config

log = logging.getLogger("meshcore_monitor.enrich")


def build_candidates(cfg: dict) -> dict[int, list[tuple[str, bytes]]]:
    ch_cfg = cfg.get("channels") or {}
    pub_key = None
    if ch_cfg.get("public_key16"):
        try:
            pub_key = bytes.fromhex(str(ch_cfg["public_key16"]))
        except ValueError:
            pass
    static = Ingest._parse_static_keys(ch_cfg.get("static"))
    return ch.build_key_candidates(list(ch_cfg.get("known") or []), pub_key,
                                   static)


def backfill(db: MonitorDB, key_candidates: dict) -> tuple[int, int]:
    """Läuft über alle GRP-Pakete ohne channel_mac_name und löst auf, wo
    ein bekannter Key die MAC verifiziert. Gibt (geprüft, aufgelöst) zurück."""
    rows = db.con.execute(
        """SELECT id, raw, pkey_hash, channel_hash FROM packets
           WHERE valid=1 AND ptype IN ({}) AND channel_hash IS NOT NULL
             AND channel_mac_name IS NULL
           ORDER BY id""".format(",".join(str(t) for t in PAYLOAD_TYPES_GROUP))
    ).fetchall()

    checked = resolved = 0
    for row in rows:
        from . import decoder
        dp = decoder.decode(row["raw"])
        if not dp.valid or dp.channel_mac is None or not dp.ciphertext:
            continue
        checked += 1
        cands = key_candidates.get(dp.channel_hash, [])
        name = ch.resolve_channel_by_mac(cands, dp.channel_mac, dp.ciphertext)
        if name:
            db.con.execute(
                "UPDATE packets SET channel_mac_name=? WHERE id=?",
                (name, row["id"]),
            )
            if row["pkey_hash"]:
                db.set_message_channel_name(
                    row["pkey_hash"], dp.channel_hash, name)
            resolved += 1
    db.commit()
    return checked, resolved


def main(argv=None):
    ap = argparse.ArgumentParser(description="MAC-Backfill für Meshcore_Monitor")
    ap.add_argument("--config", default="config.yaml")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(name)s %(levelname)s %(message)s")
    cfg = load_config(args.config)
    db = MonitorDB((cfg.get("database") or {}).get("path", "data/monitor.db"))
    cands = build_candidates(cfg)
    checked, resolved = backfill(db, cands)
    log.info("Backfill: %d Pakete geprüft, %d per MAC aufgelöst (%d Key-Kandidaten-Bytes)",
             checked, resolved, len(cands))
    db.close()


if __name__ == "__main__":
    main()
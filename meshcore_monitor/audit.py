"""Namens-Audit: prüft, ob Message-Kanalnamen MAC-berechtigt sind.

Früherer Ingest-Namens-Fallback: Bei Hash-Kollisionen wurde eine
Meldung unter Umständen mit dem ersten bekannten Kanalnamen des Hashes
versehen, obwohl die Paket-MAC zu KEINEM Kandidaten passte (Fehlzuordnung,
z. B. fremder Traffic auf #de-bw-Hash 0x45).

Dieses Tool prüft JEDE benannte Meldung nach: Sind Pakete mit MAC vorhanden,
verifiziert KEINE dieser MACs den Meldungsnamen → Name wird entfernt (NULL).
Pakete ohne MAC lassen sich nicht auditieren (Best-Effort-Name bleibt).

Rein lesend bis auf das Entfernen unberechtigter Namen — kein Entschlüsseln,
nur HMAC-Vergleich. Verwendung auf dem Pi::

    python3 -m meshcore_monitor.audit --config config.yaml
"""
from __future__ import annotations

import argparse
import logging
from collections import Counter

from . import channels as ch
from .db import MonitorDB
from .enrich import build_candidates

log = logging.getLogger("meshcore_monitor.audit")


def name_to_key(cfg: dict) -> dict[str, bytes]:
    """Alle bekannten Kanalnamen → key16 (known + Public + static)."""
    out: dict[str, bytes] = {}
    cands = build_candidates(cfg)
    for cands_for_hash in cands.values():
        for name, key in cands_for_hash:
            out[name] = key
    return out


def audit(db: MonitorDB, keys: dict[str, bytes]) -> dict[str, int]:
    """Audit alle benannten Messages; nicht MAC-berechtigte Namen entfernen.

    Gibt Zählungen zurück: geaudited, behalten, entfernt, ohne-mac,
    unbekannter-name.
    """
    rows = db.con.execute(
        """SELECT pkey_hash, channel_hash, channel_name FROM messages
           WHERE channel_name IS NOT NULL"""
    ).fetchall()

    stats = Counter()
    removed_by_name: Counter = Counter()
    from . import decoder

    for row in rows:
        stats["geaudited"] += 1
        name = row["channel_name"]
        if name not in keys:
            stats["unbekannter-name"] += 1
            log.warning("Message-Name %r nicht in der Config — belassen", name)
            continue

        pkts = db.con.execute(
            """SELECT raw FROM packets
               WHERE pkey_hash=? AND channel_hash=? AND valid=1""",
            (row["pkey_hash"], row["channel_hash"]),
        ).fetchall()

        mac_seen = False
        justified = False
        for (raw,) in pkts:
            dp = decoder.decode(raw)
            if not dp.valid or dp.channel_mac is None or not dp.ciphertext:
                continue
            mac_seen = True
            if ch.verify_channel_mac(keys[name], dp.channel_mac, dp.ciphertext):
                justified = True
                break

        if not mac_seen:
            stats["ohne-mac"] += 1  # nicht auditierbar — Name bleibt
        elif justified:
            stats["behalten"] += 1
        else:
            db.con.execute(
                """UPDATE messages SET channel_name=NULL
                   WHERE pkey_hash=? AND channel_hash=?""",
                (row["pkey_hash"], row["channel_hash"]),
            )
            stats["entfernt"] += 1
            removed_by_name[name] += 1

    db.commit()
    if removed_by_name:
        detail = ", ".join(f"{n}×{c}" for n, c in removed_by_name.most_common())
        log.info("Entfernte Namen: %s", detail)
    log.info("Audit: %d geaudited, %d behalten, %d entfernt, "
             "%d ohne-MAC (unauditabel), %d unbekannter-Name",
             stats["geaudited"], stats["behalten"], stats["entfernt"],
             stats["ohne-mac"], stats["unbekannter-name"])
    return dict(stats)


def main(argv=None):
    ap = argparse.ArgumentParser(description="MAC-Audit der Message-Kanalnamen")
    ap.add_argument("--config", default="config.yaml")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(name)s %(levelname)s %(message)s")
    from .ingest import load_config
    cfg = load_config(args.config)
    db = MonitorDB((cfg.get("database") or {}).get("path", "data/monitor.db"))
    audit(db, name_to_key(cfg))
    db.close()


if __name__ == "__main__":
    main()

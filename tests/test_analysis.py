"""Tests für Herkunfts-Aggregation (origin_stats): Hash-Varianten
(1/2/3-Byte-Kodierung desselben Repeaters) müssen zusammengeführt werden —
sonst erscheint er in der Herkunft-Liste mehrfach mit geteilten Zahlen."""
import tempfile
import time
import unittest
from pathlib import Path

from meshcore_monitor.analysis import origin_stats
from meshcore_monitor.db import MonitorDB


def _node(db, h3, name):
    db.con.execute(
        "INSERT INTO nodes (hash3, hash2, hash1, pubkey, name, advert_count,"
        " last_seen) VALUES (?,?,?,?,?,1,1.0)",
        (h3, h3[:4], int(h3[:2], 16), "pk-" + h3, name))


class TestOriginStats(unittest.TestCase):
    def test_merges_variants_of_same_node(self):
        tmp = tempfile.TemporaryDirectory()
        db = MonitorDB(str(Path(tmp.name) / "t.db"))
        _node(db, "a7be28", "HeinHertz")
        _node(db, "dead01", "FremdRel")
        now = time.time()
        for up, n in [("a7be28", 5), ("a7be", 3), ("a7", 1), ("dead01", 2)]:
            for _ in range(n):
                db.insert_packet({"ts": now, "raw": "00", "valid": 1,
                                  "upstream": up})
        db.commit()
        stats = origin_stats(db.con, 0, limit=10)
        by_name = {s["name"]: s for s in stats}
        self.assertEqual(by_name["HeinHertz"]["n"], 9)   # 5+3+1 verschmolzen
        self.assertEqual(by_name["FremdRel"]["n"], 2)
        self.assertEqual(len(stats), 2)                  # keine Duplikate!
        self.assertEqual(by_name["HeinHertz"]["hash"], "a7be28")
        db.close()
        tmp.cleanup()

    def test_ambiguous_single_byte_stays_separate(self):
        """1-Byte-Hash ist mehrdeutig, wenn mehrere Knoten denselben
        Erstbyte teilen → darf NICHT einem willkürlich zugeordnet werden."""
        tmp = tempfile.TemporaryDirectory()
        db = MonitorDB(str(Path(tmp.name) / "t.db"))
        _node(db, "0a0102", "A")
        _node(db, "0a0304", "B")
        db.insert_packet({"ts": time.time(), "raw": "00", "valid": 1,
                          "upstream": "0a"})
        db.commit()
        stats = origin_stats(db.con, 0)
        self.assertEqual(len(stats), 1)
        self.assertEqual(stats[0]["name"], "0a")   # ungelöst → Hex-Anzeige
        db.close()
        tmp.cleanup()

    def test_where_filter(self):
        tmp = tempfile.TemporaryDirectory()
        db = MonitorDB(str(Path(tmp.name) / "t.db"))
        _node(db, "a7be28", "HeinHertz")
        now = time.time()
        db.insert_packet({"ts": now, "raw": "00", "valid": 1,
                          "upstream": "a7be28", "channel_hash": 0x5A})
        db.insert_packet({"ts": now, "raw": "00", "valid": 1,
                          "upstream": "a7be28", "channel_hash": 0x28})
        db.commit()
        stats = origin_stats(db.con, 0, where="channel_hash = ?", args=[0x5A])
        self.assertEqual(len(stats), 1)
        self.assertEqual(stats[0]["n"], 1)
        db.close()
        tmp.cleanup()


if __name__ == "__main__":
    unittest.main(verbosity=2)
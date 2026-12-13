"""Tests für MonitorDB-Helfer: active_channel_names (Anzeige-Filter für
/channels — nur Kanäle mit Paketen im Zeitfenster)."""
import tempfile
import time
import unittest
from pathlib import Path

from meshcore_monitor.db import MonitorDB


def _db():
    tmp = tempfile.TemporaryDirectory()
    return MonitorDB(str(Path(tmp.name) / "t.db"))


class TestActiveChannelNames(unittest.TestCase):
    def test_only_names_with_packets_in_window(self):
        db = _db()
        now = time.time()
        for name, ts in [("#fresh", now - 3600),
                         ("#border", now - 86400 + 60),
                         ("#stale", now - 10 * 86400),
                         (None, now - 60)]:
            db.insert_packet({"ts": ts, "raw": "00", "valid": 1,
                              "channel_mac_name": name})
        db.commit()
        active = db.active_channel_names(now - 86400)
        # #fresh (frisch) + #border (knapp innerhalb) — #stale und
        # Name-loser Paket raus
        self.assertEqual(active, {"#fresh", "#border"})
        db.close()

    def test_empty_window_returns_empty_set(self):
        db = _db()
        now = time.time()
        db.insert_packet({"ts": now - 60, "raw": "00", "valid": 1,
                          "channel_mac_name": "#irgendwas"})
        db.commit()
        self.assertEqual(db.active_channel_names(now + 60), set())
        db.close()


if __name__ == "__main__":
    unittest.main()
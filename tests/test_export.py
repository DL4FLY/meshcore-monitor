"""Export-Tests: Whitelist-Prinzip + Snapshot-Erzeugung.

Läuft komplett ohne MQTT; jinja2 wird nur auf dem Pi benötigt
(macOS-Systempython hat es nicht → skip).
"""
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

from meshcore_monitor.db import MonitorDB
from meshcore_monitor.export import collect
from meshcore_monitor.ingest import Ingest

HAVE_JINJA = importlib.util.find_spec("jinja2") is not None

VECTORS = json.loads((Path(__file__).parent / "vectors.json").read_text(encoding="utf-8"))


class TestExportWhitelist(unittest.TestCase):
    """collect() liefert nur Aggregate — keine Rohdaten-Felder."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        db_path = str(Path(self.tmp.name) / "export_test.db")
        self.db = MonitorDB(db_path)
        self.ing = Ingest({
            "channels": {"known": ["#karlsruhe", "#test"],
                         "public_key16": "8b3387e9c5cdea6ac9e5edbaa115cd72"},
            "regions": {"names": ["de", "de-bw", "de-bw-ka"]},
            "database": {"path": db_path},
            "features": {},
        }, self.db)
        for v in VECTORS["packets"]:
            self.ing.process_packet({
                "timestamp": "2026-12-11T16:00:00+00:00", "raw": v["raw"],
                "SNR": v.get("oh_snr"), "RSSI": v.get("oh_rssi"),
                "hash": "EXP" + str(v["oh_type"])})
        self.db.commit()   # Batch-Commit sonst erst ab 50 Paketen — collect()
        # öffnet eine zweite (read-only) Verbindung und sähe sonst nichts
        self.db_path = db_path

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def test_collect_has_aggregates_only(self):
        data = collect(self.db_path, hours=168)
        self.assertIn("packets_24h", data["totals"])
        self.assertGreater(data["totals"]["packets_window"], 0)
        # Whitelist: keine Rohpaket-/Inhalts-Felder im Datensatz
        dumped = json.dumps(data).lower()
        for forbidden in ('"raw"', "ciphertext", "sender", "plaintext",
                          "channel_mac\"", "pkey_hash"):
            self.assertNotIn(forbidden, dumped,
                             f"Export enthält verbotenes Feld {forbidden}")
        # Erwartungen an die Aggregat-Inhalte
        self.assertTrue(data["channels"], "Kanal-Aggregat fehlt")
        for c in data["channels"]:
            self.assertNotIn("pkey_hash", c)
        self.assertIsInstance(data["matrix"], dict)
        self.assertIsInstance(data["nodes"], list)
        self.assertIn("labels", data["snr_hist"])


@unittest.skipUnless(HAVE_JINJA, "jinja2 fehlt (auf dem Pi vorhanden)")
class TestExportRender(unittest.TestCase):
    def test_render_writes_files(self):
        from meshcore_monitor.export import render
        with tempfile.TemporaryDirectory() as td:
            data = {"generated": "test", "window_hours": 1,
                    "totals": {"packets_24h": 0, "packets_window": 0, "nodes": 0},
                    "observer": {}, "hourly": [], "types": [], "channels": [],
                    "regions": [], "hops": [],
                    "matrix": {"regions": [], "channels": []},
                    "nodes": [], "snr_hist": {"labels": [], "counts": []},
                    "origins": []}
            render(data, td)
            self.assertTrue((Path(td) / "index.html").exists())
            self.assertTrue((Path(td) / "data.json").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
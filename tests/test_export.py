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
from meshcore_monitor.export import collect, export_enabled, push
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

    def test_exact_names_filters_private_channels(self):
        """Private (statische) Kanäle dürfen NIE in den öffentlichen Export:
        _exact_names überspringt sie, ihr Hash bleibt anonym (0xNN)."""
        import time as _t
        from meshcore_monitor.export import _exact_names
        # privater Kanal (Pinguinkolonie, 0xF4) + öffentlicher Kontrast (#kontrolle, 0x7E)
        for ch, name in ((0xF4, "Pinguinkolonie"), (0x7E, "#kontrolle")):
            self.db.insert_packet({
                "ts": _t.time(), "raw": "14" + f"{ch:02x}" + "aabb" + "cc" * 16,
                "valid": 1, "ptype": 5, "type_name": "GRP_TXT",
                "channel_hash": ch, "channel_mac_name": name,
                "pkey_hash": f"PV{ch:02x}", "snr": 5.0})
        self.db.commit()
        con = self.db.con
        self.assertEqual(_exact_names(con).get(0xF4), "Pinguinkolonie")
        self.assertEqual(_exact_names(con).get(0x7E), "#kontrolle")
        filt = _exact_names(con, frozenset({"Pinguinkolonie"}))
        self.assertNotIn(0xF4, filt)                       # privat raus
        self.assertEqual(filt.get(0x7E), "#kontrolle")     # öffentlich bleibt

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


class TestPushConfig(unittest.TestCase):
    """push()-Konfigurationspfade — deterministisch, ohne Netzwerk/paramiko.

    Paramiko wird erst NACH der Zugangsdaten-Prüfung lazy importiert;
    diese Tests laufen deshalb auch im stdlib-only-CI-Job.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        out = Path(self.tmp.name) / "out"
        out.mkdir()
        (out / "data.json").write_text("{}", encoding="utf-8")
        self.out = out

    def tearDown(self):
        self.tmp.cleanup()

    def _cfg(self, target: dict) -> dict:
        return {"export": {"target": target}}

    def test_method_none_is_noop(self):
        push(self._cfg({"method": "none"}), self.out)   # wirft nicht

    def test_missing_host_or_user(self):
        with self.assertRaises(SystemExit):
            push(self._cfg({"method": "sftp", "host": "", "user": "u"}), self.out)

    def test_sftp_without_credentials(self):
        with self.assertRaises(SystemExit) as cm:
            push(self._cfg({"method": "sftp", "host": "h", "user": "u"}), self.out)
        self.assertIn("password_file", str(cm.exception))

    def test_sftp_password_file_missing(self):
        gone = str(Path(self.tmp.name) / "gibts-nicht.pass")
        cfg = self._cfg({"method": "sftp", "host": "h", "user": "u",
                         "password_file": gone})
        with self.assertRaises(SystemExit) as cm:
            push(cfg, self.out)
        self.assertIn("password_file fehlt", str(cm.exception))

    def test_unknown_method(self):
        with self.assertRaises(SystemExit) as cm:
            push(self._cfg({"method": "telepathie", "host": "h", "user": "u"}),
                 self.out)
        self.assertIn("unbekannte Push-Methode", str(cm.exception))


class TestExportEnabledFlag(unittest.TestCase):
    """export.enabled ist der Kill-Schalter; fehlender Schlüssel = aktiv
    (Abwärtskompatibilität für bestehende Configs ohne das Feld)."""

    def test_missing_means_enabled(self):
        self.assertTrue(export_enabled({}))
        self.assertTrue(export_enabled({"export": {}}))
        self.assertTrue(export_enabled({"export": {"target": {"method": "none"}}}))

    def test_explicit_flags(self):
        self.assertFalse(export_enabled({"export": {"enabled": False}}))
        self.assertTrue(export_enabled({"export": {"enabled": True}}))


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
"""Export-Tests: Whitelist-Prinzip + Snapshot-Erzeugung.

Läuft komplett ohne MQTT; jinja2 wird nur auf dem Pi benötigt
(macOS-Systempython hat es nicht → skip).
"""
import importlib.util
import json
import tempfile
import time
import unittest
from datetime import datetime, timezone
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
        self.now_iso = datetime.now(timezone.utc).isoformat()
        for v in VECTORS["packets"]:
            self.ing.process_packet({
                "timestamp": self.now_iso, "raw": v["raw"],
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
                    "widget": {"packets_24h": 0, "types": [], "channels": []},
                    "origins": []}
            render(data, td)
            self.assertTrue((Path(td) / "index.html").exists())
            self.assertTrue((Path(td) / "data.json").exists())
            self.assertTrue((Path(td) / "widget.html").exists())


class TestExportChannelDelivery(unittest.TestCase):
    """Pfad-Analyse im öffentlichen Export: delivery-Daten pro
    Matrix-Kanal — nur Aggregate, private Kanäle bleiben anonym."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.tmp.name) / "d.db")
        self.db = MonitorDB(self.db_path)
        for h3, name in (("a7be28", "HeinHertz"), ("dead01", "FremdRel")):
            self.db.con.execute(
                "INSERT INTO nodes (hash3, hash2, hash1, pubkey, name,"
                " advert_count, last_seen) VALUES (?,?,?,?,?,1,1.0)",
                (h3, h3[:4], int(h3[:2], 16), "pk-" + h3, name))
        now = time.time()
        for _ in range(2):
            self.db.insert_packet({
                "ts": now, "raw": "00", "valid": 1,
                "path": ["a7be28", "dead01"], "upstream": "dead01",
                "channel_hash": 0x5A, "region": "de-bw-ka"})
        self.db.commit()

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def _matrix_channel(self, data, h=0x5A):
        return next(c for c in data["matrix"]["channels"] if c["hash"] == h)

    def test_delivery_aggregates(self):
        data = collect(self.db_path)
        dl = self._matrix_channel(data)["delivery"]
        self.assertEqual(dl["total"], 2)
        self.assertEqual(dl["pathed"], 2)
        rep = {r["name"]: r for r in dl["repeaters"]}
        self.assertEqual(rep["HeinHertz"]["n"], 2)
        self.assertEqual(rep["HeinHertz"]["direct"], 0)   # nie letzter Hop
        self.assertEqual(rep["FremdRel"]["direct"], 2)    # immer letzter Hop
        self.assertEqual(dl["origins"][0]["name"], "HeinHertz")   # path[0]
        self.assertEqual(dl["chains"][0]["label"], "HeinHertz → FremdRel")
        self.assertEqual(dl["chains"][0]["n"], 2)
        # Zeitstempel sind vorgeformt — keine Roh-Floats im öffentlichen JSON
        self.assertRegex(dl["chains"][0]["last"], r"^\d{2}\.\d{2}\. \d{2}:\d{2}$")

    def test_private_channel_stays_anonym(self):
        """MAC-aufgelöster PRIVATER Kanalname darf öffentlich nur als
        0xNN auftauchen — delivery-Daten sind hash-keyed, ohne Namen."""
        self.db.insert_packet({
            "ts": time.time(), "raw": "00", "valid": 1,
            "path": ["a7be28"], "upstream": "a7be28",
            "channel_hash": 0x5A, "region": "de-bw-ka",
            "channel_mac_name": "Pinguinkolonie"})
        self.db.commit()
        data = collect(self.db_path, private_names={"Pinguinkolonie"})
        mch = self._matrix_channel(data)
        self.assertEqual(mch["label"], "0x5a")
        self.assertFalse(mch["resolved"])
        self.assertEqual(mch["delivery"]["pathed"], 3)
        self.assertNotIn("Pinguinkolonie", json.dumps(data))

    def test_matrix_split_by_name(self):
        """Kollidierender Hash wird in der Matrix PRO MAC-Name
        aufgesplittet: benannte Zeilen mit eigenen Zellen +
        name-gefilterter Delivery; der anonyme Rest = „0x5a (gemischt)"
        (Delivery hash-weit, wie im Live-Dashboard)."""
        now = time.time()
        for nm, path in [("#karlsruhe", ["a7be28", "dead01"]),
                         ("#karlsruhe", ["a7be28", "dead01"]),
                         ("#test-bw", ["dead01"])]:
            self.db.insert_packet({
                "ts": now, "raw": "00", "valid": 1, "path": path,
                "upstream": path[-1], "channel_hash": 0x5A,
                "region": "de-bw", "channel_mac_name": nm})
        self.db.commit()
        data = collect(self.db_path)
        by_label = {c["label"]: c for c in data["matrix"]["channels"]}
        self.assertEqual(by_label["#karlsruhe"]["tot"], 2)
        self.assertEqual(by_label["#karlsruhe"]["name"], "#karlsruhe")
        self.assertEqual(by_label["#karlsruhe"]["key"], "5a|#karlsruhe")
        self.assertEqual(by_label["#karlsruhe"]["cells"], {"de-bw": 2})
        self.assertEqual(by_label["#test-bw"]["tot"], 1)
        # setUp: 2 anonyme Pakete auf 0x5a (de-bw-ka) → gemischt-Zeile
        self.assertEqual(by_label["0x5a (gemischt)"]["tot"], 2)
        # Delivery: benannt → auf Name gefiltert; anonym → hash-weit
        self.assertEqual(by_label["#karlsruhe"]["delivery"]["total"], 2)
        self.assertEqual(by_label["#test-bw"]["delivery"]["total"], 1)
        self.assertEqual(by_label["0x5a (gemischt)"]["delivery"]["total"], 5)


class TestChannelNameSplit(unittest.TestCase):
    """Kanal-Übersicht im Export: kollidierende Hashes werden pro
    MAC-Name getrennt ausgewiesen; anonyme Pakete bilden eine
    „(gemischt)"-Zeile; Roh-Namen tauchen nirgends auf."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.tmp.name) / "d.db")
        self.db = MonitorDB(self.db_path)
        now = time.time()
        rows = [("#test-bw", 2), ("#karlsruhe", 1), (None, 1)]
        for i, (nm, n) in enumerate(rows):
            for _ in range(n):
                self.db.insert_packet({
                    "ts": now + i, "raw": "00", "valid": 1,
                    "path": ["a7be28"], "upstream": "a7be28",
                    "channel_hash": 0x5A, "region": "de-bw",
                    "channel_mac_name": nm})
        self.db.commit()

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def test_rows_split_by_name(self):
        data = collect(self.db_path, private_names={"Pinguinkolonie"})
        by_label = {c["label"]: c for c in data["channels"]
                    if c["channel_hash"] == 0x5A}
        self.assertEqual(by_label["#test-bw"]["n"], 2)
        self.assertTrue(by_label["#test-bw"]["resolved"])
        self.assertEqual(by_label["#karlsruhe"]["n"], 1)
        self.assertEqual(by_label["0x5a (gemischt)"]["n"], 1)
        self.assertFalse(by_label["0x5a (gemischt)"]["resolved"])
        # kein Roh-Name-Feld in den exported rows
        for c in data["channels"]:
            self.assertNotIn("channel_mac_name", c)

    def test_private_name_never_in_rows(self):
        self.db.insert_packet({
            "ts": time.time(), "raw": "00", "valid": 1,
            "channel_hash": 0x5A, "channel_mac_name": "Pinguinkolonie"})
        self.db.commit()
        data = collect(self.db_path, private_names={"Pinguinkolonie"})
        blob = json.dumps(data)
        self.assertNotIn("Pinguinkolonie", blob)
        gemischt = [c for c in data["channels"]
                    if c["label"] == "0x5a (gemischt)"]
        # anonyme Zeile (1) + privatisierte Zeile (1) — beide „gemischt"
        self.assertEqual(sum(c["n"] for c in gemischt), 2)

    def test_anonymous_never_inherits_name_label(self):
        """Eine anonyme Gruppe darf nie den historisch dominanten
        Kanalnamen tragen (sonst erscheint verwirrend „#78 (unbek.)")."""
        with tempfile.TemporaryDirectory() as td:
            p = str(Path(td) / "x.db")
            db = MonitorDB(p)
            now = time.time()
            db.insert_packet({"ts": now - 10 * 86400, "raw": "00", "valid": 1,
                              "channel_hash": 0x5A,
                              "channel_mac_name": "#karlsruhe"})
            db.insert_packet({"ts": now, "raw": "00", "valid": 1,
                              "channel_hash": 0x5A, "channel_mac_name": None})
            db.commit()
            db.close()
            data = collect(p, hours=1)
        rows = [c for c in data["channels"] if c["channel_hash"] == 0x5A]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["label"], "0x5a")
        self.assertIsNone(rows[0]["name"])
        self.assertFalse(rows[0]["resolved"])

    def test_widget_data_aggregate_only(self):
        """Widget-Daten (Homepage-Einbettung): 24-h-Zähler + Donut-Aggregate
        im Snapshot-Fenster, ebenfalls ohne private Namen / Rohfelder."""
        self.db.insert_packet({
            "ts": time.time(), "raw": "00", "valid": 1,
            "channel_hash": 0x5A, "channel_mac_name": "Pinguinkolonie"})
        self.db.commit()
        data = collect(self.db_path, private_names={"Pinguinkolonie"})
        w = data["widget"]
        self.assertEqual(w["packets_24h"], data["totals"]["packets_24h"])
        labels = {c["label"] for c in w["channels"]}
        self.assertIn("#test-bw", labels)
        self.assertIn("0x5a (gemischt)", labels)
        self.assertNotIn("Pinguinkolonie", json.dumps(w))
        for c in w["channels"]:
            self.assertNotIn("channel_mac_name", c)

    def test_widget_channels_use_snapshot_window(self):
        """Homepage-Widget muss im selben Zeitfenster wie die öffentliche
        Übersicht/Auswertung rechnen — sonst nennt es einen anderen
        Spitzenkanal (z. B. 24-h-Spitzenreiter statt 168-h-Spitzenreiter)."""
        with tempfile.TemporaryDirectory() as td:
            p = str(Path(td) / "w.db")
            db = MonitorDB(p)
            now = time.time()
            # #kurz dominiert die letzten 24 h, #lang das 168-h-Fenster
            for _ in range(5):
                db.insert_packet({
                    "ts": now - 3600, "raw": "00", "valid": 1,
                    "channel_hash": 0x11, "channel_mac_name": "#kurz",
                    "pkey_hash": f"K{_}"})
            for _ in range(8):
                db.insert_packet({
                    "ts": now - 3 * 86400, "raw": "00", "valid": 1,
                    "channel_hash": 0x22, "channel_mac_name": "#lang",
                    "pkey_hash": f"L{_}"})
            db.commit()
            db.close()
            data = collect(p, hours=168)
            data24 = collect(p, hours=24)
        self.assertEqual(data["channels"][0]["label"], "#lang")
        self.assertEqual(data["widget"]["channels"][0]["label"], "#lang")
        # anderes Fenster: beide Listen wechseln gemeinsam zu #kurz
        self.assertEqual(data24["channels"][0]["label"], "#kurz")
        self.assertEqual(data24["widget"]["channels"][0]["label"], "#kurz")

    def test_channel_daily_trend_14_days(self):
        """Kanalweise 14-Tage-Zeitreihe (Aggregat) in data.channels und
        data.matrix.channels — gleiche Tageswerte, lückenlos."""
        with tempfile.TemporaryDirectory() as td:
            p = str(Path(td) / "trend.db")
            db = MonitorDB(p)
            now = time.time()
            for days_ago, n in ((0, 2), (1, 4), (8, 1)):
                for i in range(n):
                    db.insert_packet({
                        "ts": now - days_ago * 86400, "raw": "00",
                        "valid": 1, "channel_hash": 0x62,
                        "channel_mac_name": "#wetter", "region": "de-bw",
                        "pkey_hash": f"W{days_ago}-{i}"})
            db.commit()
            data = collect(p, hours=168)
        ch = next(c for c in data["channels"] if c["label"] == "#wetter")
        mat = next(c for c in data["matrix"]["channels"]
                   if c["label"] == "#wetter")
        for d in (ch["daily"], mat["daily"]):
            self.assertEqual(d["days"], 14)
            self.assertEqual(len(d["labels"]), 14)
            self.assertEqual(len(d["data"]), 14)
            self.assertEqual(d["total"], 7)
            self.assertEqual(d["avg"], 0.5)      # 7 Pakete / 14 Tage
            self.assertEqual(d["last7"], 6)
            self.assertEqual(d["prev7"], 1)
        self.assertEqual(ch["daily"]["data"], mat["daily"]["data"])
        # Widget bleibt schlank (keine 14-Tage-Reihen)
        self.assertTrue(all("daily" not in c
                            for c in data["widget"]["channels"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
"""Offline-Tests für Advert-Parser und Ingest-Pipeline (kein MQTT nötig).

Nutzt tests/vectors.json (von der Pi generiert: echte Pakete + Regionsvektoren)
und synthetische Pakete. Die Ingest-Tests schreiben in eine temporäre DB.
"""
import json
import tempfile
import unittest
from pathlib import Path

from meshcore_monitor import channels, decoder
from meshcore_monitor import enrich
from meshcore_monitor.advert import parse_advert
from meshcore_monitor.db import MonitorDB
from meshcore_monitor.ingest import Ingest

VECTORS = json.loads((Path(__file__).parent / "vectors.json").read_text(encoding="utf-8"))

PUBLIC_KEY16 = "8b3387e9c5cdea6ac9e5edbaa115cd72"


def make_cfg(db_path: str) -> dict:
    return {
        "mqtt": {"host": "127.0.0.1", "port": 1883,
                 "topics": ["meshcore/FKB/+/packets", "meshcore/FKB/+/status"]},
        "channels": {
            "known": ["#karlsruhe", "#mowas-ka", "#test", "#wetter", "#ping",
                      "#ka-pf", "#stuttgart", "#pamina", "#repeater-admin-ka"],
            "public_key16": PUBLIC_KEY16,
        },
        "regions": {"names": ["de", "de-bw", "de-bw-ka", "de-bw-pf", "de-rp",
                              "de-sued", "nordbaden", "pamina", "upper-rhine",
                              "rhein-neckar"]},
        "database": {"path": db_path, "retention_days": 90},
        "features": {},
    }


def synth_advert_raw() -> str:
    """Synthetisches ADVERT-Paket (Route 1, ohne tc): TestKnoten bei
    49.01426/8.38442, Typ Repeater."""
    import struct
    pubkey = bytes(range(32))
    ts = 1797000000
    sig = bytes(64)
    app = bytes([0x92])  # flags: has_name|has_loc|Typ 2 (Repeater)
    app += struct.pack("<ii", 49014260, 8384420)  # lat/lon × 1e6
    app += "TestKnoten".encode("utf-8")
    payload = pubkey + struct.pack("<I", ts) + sig + app
    header = (4 << 2) | 1  # V1, ADVERT, FLOOD(route 1)
    return bytes([header, 0x00]) + payload  # path_len 0


class TestAdvertParser(unittest.TestCase):
    def test_synthetic_roundtrip(self):
        raw = synth_advert_raw()  # liefert bereits bytes
        dp = decoder.decode(raw)
        self.assertTrue(dp.valid, dp.error)
        self.assertEqual(dp.payload_type, 4)
        adv = parse_advert(dp.payload)
        self.assertTrue(adv.valid, adv.error)
        self.assertEqual(adv.name, "TestKnoten")
        self.assertEqual(adv.node_type, 2)
        self.assertEqual(adv.node_type_name, "Repeater")
        self.assertAlmostEqual(adv.latitude, 49.01426, places=5)
        self.assertAlmostEqual(adv.longitude, 8.38442, places=5)
        self.assertEqual(adv.pubkey, bytes(range(32)))
        self.assertEqual(adv.timestamp, 1797000000)
        self.assertEqual(adv.hash3, bytes(range(3))[:3].hex())

    def test_real_advert_vector(self):
        adverts = [v for v in VECTORS["packets"] if v["oh_type"] == 4]
        self.assertTrue(adverts, "keine Advert in vectors.json")
        for v in adverts:
            dp = decoder.decode(v["raw"])
            self.assertTrue(dp.valid, dp.error)
            adv = parse_advert(dp.payload)
            self.assertTrue(adv.valid, adv.error)
            self.assertEqual(len(adv.pubkey), 32)
            self.assertGreater(adv.timestamp, 1_600_000_000)
            if adv.latitude is not None:
                self.assertTrue(-90 <= adv.latitude <= 90)
                self.assertTrue(-180 <= adv.longitude <= 180)


class TestIngestPipeline(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        db_path = str(Path(self.tmp.name) / "test.db")
        self.db = MonitorDB(db_path)
        self.ing = Ingest(make_cfg(db_path), self.db)

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def test_region_vectors_resolved_and_stored(self):
        for v in VECTORS["regions"]:
            with self.subTest(code=v["expected_code"], region=v["expected_region"]):
                data = {"timestamp": "2026-12-11T16:00:00+00:00", "raw": v["raw"],
                        "SNR": "1.5", "RSSI": "-95", "hash": "TESTHASH1"}
                rec = self.ing.process_packet(data)
                self.assertTrue(rec["valid"], rec.get("decode_error"))
                self.assertEqual(rec["region"], v["expected_region"])
                self.assertEqual(rec["tc1"], v["expected_code"])
        row = self.db.con.execute(
            "SELECT COUNT(*) n FROM packets WHERE valid=1").fetchone()
        self.assertEqual(row["n"], len(VECTORS["regions"]))

    def test_group_packet_channel_names(self):
        # GRP_TXT mit Kanal-Hash 0x5A (#karlsruhe + #mowas-ka Kollision), Route 0
        raw = ("14" "abc60000" "00" "5a" "b4ae" + "aa" * 16)
        data = {"timestamp": "2026-12-11T16:00:00+00:00", "raw": raw,
                "SNR": "10.5", "RSSI": "-81", "hash": "GRPTEST01"}
        rec = self.ing.process_packet(data)
        self.assertTrue(rec["valid"], rec.get("decode_error"))
        self.assertEqual(rec["channel_hash"], 0x5A)
        names = json.loads(rec["channel_names"])
        self.assertEqual(sorted(names), sorted(["#karlsruhe", "#mowas-ka"]))
        msg = self.db.con.execute(
            "SELECT * FROM messages WHERE pkey_hash='GRPTEST01'").fetchone()
        self.assertIsNotNone(msg)
        # MAC-Gate: MAC „b4ae" passt zu KEINEM Kandidaten → bewiesener
        # Fremdkanal → Meldung bleibt ohne Namen (kein names[0]-Fallback!)
        self.assertIsNone(msg["channel_name"])
        self.assertEqual(msg["copies"], 1)
        # Zweite Kopie (anderer Pfad/SNR) -> copies=2, snr min/max
        data2 = dict(data, raw=raw, SNR="-7.25", RSSI="-106")
        self.ing.process_packet(data2)
        msg = self.db.con.execute(
            "SELECT * FROM messages WHERE pkey_hash='GRPTEST01'").fetchone()
        self.assertEqual(msg["copies"], 2)
        self.assertAlmostEqual(msg["snr_best"], 10.5)
        self.assertAlmostEqual(msg["snr_worst"], -7.25)

    def test_single_candidate_mac_mismatch_stays_unnamed(self):
        """MAC-Gate mit einem einzelnen Kandidaten auf dem Hash (hier #ping,
        On-Air 0x28): MAC passt NICHT zu dessen Key → bewiesener Fremdkanal
        (Hash-Kollision) → Meldung darf NICHT benannt werden. Regression für
        den 0xF4-Fall (Pinguinkolonie-Static-Key kollidiert mit fremdem
        Traffic; ein names[0]-Fallback hätte falsch zugeordnet)."""
        import hashlib
        import hmac as hmac_mod

        key = channels.hashtag_key16("#ping")
        ct = bytes([0xAA] * 16)
        on_air_hash = hashlib.sha256(key).digest()[0]
        self.assertEqual(on_air_hash, 0x28)  # Annahme des Tests

        # Negativ: MAC manipuliert (erstes Bit invertiert) → kein Treffer
        mac = bytearray(hmac_mod.new(key, ct, hashlib.sha256).digest()[:2])
        mac[0] ^= 0xFF
        raw = "14" "abc60000" "00" + f"{on_air_hash:02x}" + mac.hex() + ct.hex()
        rec = self.ing.process_packet(
            {"timestamp": "2026-12-11T19:00:00+00:00", "raw": raw,
             "SNR": "9.0", "RSSI": "-95", "hash": "SINGLENEG1"})
        self.assertTrue(rec["valid"], rec.get("decode_error"))
        self.assertIsNone(rec.get("channel_mac_name"))
        msg = self.db.con.execute(
            "SELECT channel_name FROM messages WHERE pkey_hash='SINGLENEG1'"
        ).fetchone()
        self.assertIsNone(msg["channel_name"])

        # Positive Kontrolle: korrekte MAC → wird benannt
        mac_ok = hmac_mod.new(key, ct, hashlib.sha256).digest()[:2]
        raw2 = "14" "abc60000" "00" + f"{on_air_hash:02x}" + mac_ok.hex() + ct.hex()
        rec2 = self.ing.process_packet(
            {"timestamp": "2026-12-11T19:01:00+00:00", "raw": raw2,
             "SNR": "9.0", "RSSI": "-95", "hash": "SINGLEPOS1"})
        self.assertEqual(rec2["channel_mac_name"], "#ping")
        msg2 = self.db.con.execute(
            "SELECT channel_name FROM messages WHERE pkey_hash='SINGLEPOS1'"
        ).fetchone()
        self.assertEqual(msg2["channel_name"], "#ping")

    def test_advert_upserts_node(self):
        data = {"timestamp": "2026-12-11T16:00:00+00:00",
                "raw": synth_advert_raw(), "SNR": "11.5", "RSSI": "-81",
                "hash": "ADVTEST01"}
        rec = self.ing.process_packet(data)
        self.assertTrue(rec["valid"], rec.get("decode_error"))
        self.assertEqual(rec["advert_name"], "TestKnoten")
        node = self.db.con.execute("SELECT * FROM nodes WHERE hash3='000102'").fetchone()
        self.assertIsNotNone(node)
        self.assertEqual(node["name"], "TestKnoten")
        self.assertEqual(node["node_type_name"], "Repeater")
        self.assertAlmostEqual(node["lat"], 49.01426, places=5)
        self.assertAlmostEqual(node["lon"], 8.38442, places=5)
        self.assertEqual(node["advert_count"], 1)
        # Zweites Advert ->_count hoch, Name bleibt
        self.ing.process_packet(data)
        node = self.db.con.execute("SELECT * FROM nodes WHERE hash3='000102'").fetchone()
        self.assertEqual(node["advert_count"], 2)

    def test_real_packets_from_vectors_stored(self):
        """Alle 8 Open_Hop-Vektorpakete durch die Pipeline (valid, keine Fehler)."""
        for v in VECTORS["packets"]:
            with self.subTest(type=v["oh_type"]):
                data = {"timestamp": "2026-12-11T16:00:00+00:00", "raw": v["raw"],
                        "SNR": v.get("oh_snr"), "RSSI": v.get("oh_rssi"),
                        "hash": "VECT" + str(v["oh_type"])}
                rec = self.ing.process_packet(data)
                self.assertTrue(rec["valid"], rec.get("decode_error"))
                self.assertEqual(rec["ptype"], v["oh_type"])

    def test_mac_resolves_channel_collision(self):
        """Kollisions-Hash 0x5A (#karlsruhe + #mowas-ka): MAC-Verifikation
        ordnet das Paket EXAKT dem Kanal zu, dessen Key das HMAC bestätigt."""
        import hashlib
        import hmac as hmac_mod

        key = channels.hashtag_key16("#mowas-ka")
        ct = bytes(range(16))
        mac = hmac_mod.new(key, ct, hashlib.sha256).digest()[:2]
        raw = "14" "abc60000" "00" + "5a" + mac.hex() + ct.hex()
        data = {"timestamp": "2026-12-11T18:00:00+00:00", "raw": raw,
                "SNR": "8.0", "RSSI": "-90", "hash": "MACTEST1"}
        rec = self.ing.process_packet(data)
        self.assertEqual(rec["channel_hash"], 0x5A)
        self.assertEqual(rec["channel_mac_name"], "#mowas-ka")  # nicht #karlsruhe!
        msg = self.db.con.execute(
            "SELECT channel_name FROM messages WHERE pkey_hash='MACTEST1'").fetchone()
        self.assertEqual(msg["channel_name"], "#mowas-ka")

    def test_backfill_mac_resolution(self):
        """Backfill holt bei Altdaten (ohne channel_mac_name) nach."""
        import hashlib
        import hmac as hmac_mod

        key = channels.hashtag_key16("#karlsruhe")
        ct = bytes(16)
        mac = hmac_mod.new(key, ct, hashlib.sha256).digest()[:2]
        raw = "14" "abc60000" "00" + "5a" + mac.hex() + ct.hex()
        data = {"timestamp": "2026-12-11T18:00:00+00:00", "raw": raw,
                "hash": "BACKFILL1"}
        rec = self.ing.process_packet(data)
        self.assertEqual(rec["channel_mac_name"], "#karlsruhe")
        # Spalte zurücksetzen (simuliert Altdaten vor MAC-Auflösung) und nachholen
        self.db.con.execute("UPDATE packets SET channel_mac_name=NULL WHERE pkey_hash='BACKFILL1'")
        self.db.con.execute("UPDATE messages SET channel_name=NULL WHERE pkey_hash='BACKFILL1'")
        self.db.commit()
        checked, resolved = enrich.backfill(self.db, self.ing.key_candidates)
        self.assertGreaterEqual(resolved, 1)
        row = self.db.con.execute(
            "SELECT channel_mac_name FROM packets WHERE pkey_hash='BACKFILL1'").fetchone()
        self.assertEqual(row["channel_mac_name"], "#karlsruhe")
        msg = self.db.con.execute(
            "SELECT channel_name FROM messages WHERE pkey_hash='BACKFILL1'").fetchone()
        self.assertEqual(msg["channel_name"], "#karlsruhe")

    def test_status_insert(self):
        data = {"timestamp": "2026-12-11T16:00:43+00:00", "status": "online",
                "origin": "DB0HHS", "model": "openHop-Repeater",
                "firmware_version": "1.1.4", "radio": "869.618,62.5,8,8",
                "repeat": "off",
                "stats": {"noise_floor": -97.0, "uptime_secs": 100,
                          "packets_received": 42, "utilization_percent": 0.1}}
        self.ing.process_status(data)
        row = self.db.con.execute("SELECT * FROM status ORDER BY id DESC LIMIT 1").fetchone()
        self.assertEqual(row["origin"], "DB0HHS")
        self.assertAlmostEqual(row["noise_floor"], -97.0)
        self.assertEqual(row["packets_received"], 42)

    def test_change_log(self):
        cid = self.db.add_change("HeinrHertz", "Antenne gewechselt", author="Timm")
        rows = self.db.list_changes()
        self.assertEqual(rows[0]["id"], cid)
        self.assertEqual(rows[0]["note"], "Antenne gewechselt")


class TestCatalogCandidates(unittest.TestCase):
    """features.catalog_path: Hashtag-Namen aus dem Community-Katalog
    werden als MAC-Kandidaten genutzt (löst Nachbarregionen wie #rastatt
    auf), ohne die kuratierten Anzeige-Listen zu fluten."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = MonitorDB(str(Path(self.tmp.name) / "t.db"))
        cat = Path(self.tmp.name) / "cat.json"
        cat.write_text(json.dumps({"channels": [
            {"channel": "#katalogtest", "description": ""},  # Hashtag
            {"channel": "NichtHashtag"},                     # ohne key ignoriert
        ]}), encoding="utf-8")
        cfg = make_cfg(str(Path(self.tmp.name) / "t.db"))
        cfg["features"] = {"catalog_path": str(cat)}
        self.ing = Ingest(cfg, self.db)

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def test_catalog_name_is_mac_candidate_only(self):
        h = channels.channel_hash("#katalogtest")
        self.assertIn("#katalogtest",
                      {n for n, _ in self.ing.key_candidates.get(h, [])})
        # Anzeige-/JSON-Liste bleibt kuratiert (kein Katalog-Rauschen)
        self.assertNotIn("#katalogtest", self.ing.hash_names.get(h, []))
        self.assertNotIn("NichtHashtag",
                         {n for c in self.ing.key_candidates.values()
                          for n, _ in c})

    def test_runtime_names_merge_with_catalog(self):
        self.db.add_runtime_channel("#neuer-lokal")
        self.ing.refresh_runtime_channels()
        h1 = channels.channel_hash("#neuer-lokal")
        h2 = channels.channel_hash("#katalogtest")
        self.assertIn("#neuer-lokal",
                      {n for n, _ in self.ing.key_candidates[h1]})
        self.assertIn("#katalogtest",
                      {n for n, _ in self.ing.key_candidates.get(h2, [])})


if __name__ == "__main__":
    unittest.main(verbosity=2)
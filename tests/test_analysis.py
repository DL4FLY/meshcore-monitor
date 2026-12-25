"""Tests für Herkunfts-Aggregation (origin_stats): Hash-Varianten
(1/2/3-Byte-Kodierung desselben Repeaters) müssen zusammengeführt werden —
sonst erscheint er in der Herkunft-Liste mehrfach mit geteilten Zahlen."""
import tempfile
import time
import unittest
from datetime import datetime, timedelta
from pathlib import Path

from meshcore_monitor.analysis import (channel_daily, channel_group_label,
                                       channel_stats, node_variant_maps,
                                       origin_stats, path_delivery_stats,
                                       path_label)
from meshcore_monitor.channels import parse_channel_hash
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


class TestPathDeliveryStats(unittest.TestCase):
    """Pfad-Analyse (Herkunft/Lieferung) für den Matrix-Drill-down."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = MonitorDB(str(Path(self.tmp.name) / "t.db"))
        _node(self.db, "a7be28", "HeinHertz")
        _node(self.db, "dead01", "FremdRel")
        self.now = time.time()

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def _pk(self, path, **kw):
        self.db.insert_packet({
            "ts": self.now, "raw": "00", "valid": 1, "path": path,
            "upstream": kw.pop("upstream", path[-1] if path else None), **kw})
        self.db.commit()

    def test_variant_merge_origins_direct_chains(self):
        """1/2/3-Byte-Varianten desselben Knotens müssen in origins,
        Repeaters UND Ketten zusammenfallen."""
        self._pk(["a7be28", "dead01"])
        self._pk(["a7be", "dead"])      # 2-Byte-Varianten
        self._pk(["a7", "de"])          # 1-Byte-Varianten (eindeutig hier)
        d = path_delivery_stats(self.db.con, self.now - 3600)
        self.assertEqual(d["total"], 3)
        self.assertEqual(d["pathed"], 3)
        self.assertEqual(d["empty"], 0)
        repeaters = {r["name"]: r for r in d["repeaters"]}
        self.assertEqual(set(repeaters), {"HeinHertz", "FremdRel"})
        self.assertEqual(repeaters["HeinHertz"]["n"], 3)
        self.assertEqual(repeaters["HeinHertz"]["pct"], 100.0)
        self.assertEqual(repeaters["HeinHertz"]["direct"], 0)   # nie letzter Hop
        self.assertEqual(repeaters["FremdRel"]["direct"], 3)    # immer letzter Hop
        origins = {o["name"]: o for o in d["origins"]}
        self.assertEqual(origins["HeinHertz"]["n"], 3)          # path[0] = Herkunft
        self.assertNotIn("FremdRel", origins)
        self.assertEqual(len(d["chains"]), 1)                   # eine normalisierte Kette
        self.assertEqual(d["chains"][0]["n"], 3)
        self.assertEqual(d["chains"][0]["label"], "HeinHertz → FremdRel")

    def test_empty_paths_counted_separately(self):
        """DIREKT-Pakete (ohne Pfad) gehören nicht in die Pfad-Statistik,
        werden aber ausgewiesen (total vs. pathed/empty)."""
        self._pk(["a7be28", "dead01"])
        self._pk([])
        d = path_delivery_stats(self.db.con, self.now - 3600)
        self.assertEqual(d["total"], 2)
        self.assertEqual(d["pathed"], 1)
        self.assertEqual(d["empty"], 1)
        self.assertEqual(d["chains"][0]["label"], "HeinHertz → FremdRel")

    def test_where_filter(self):
        self._pk(["a7be28"], channel_hash=0x5A)
        self._pk(["dead01"], channel_hash=0x04)
        d = path_delivery_stats(self.db.con, self.now - 3600,
                                where="channel_hash = ?", args=[0x5A])
        self.assertEqual(d["pathed"], 1)
        self.assertEqual(d["origins"][0]["name"], "HeinHertz")
        self.assertEqual(d["total"], 1)

    def test_unresolved_and_ambiguous_hashes(self):
        """Unbekannte Hashes bleiben ehrlich einzeln; ein mehrdeutiger
        1-Byte-Hash (mehrere Knoten mit selbem Erstbyte) wird NICHT
        einem willkürlich zugeordnet, sondern als '0xNN?' ausgewiesen."""
        _node(self.db, "ab0001", "NodeA")
        _node(self.db, "ab0002", "NodeB")     # gleicher Erstbyte 0xab
        self._pk(["ff0102", "ab"])
        d = path_delivery_stats(self.db.con, self.now - 3600)
        by_name = {r["name"]: r for r in d["repeaters"]}
        self.assertEqual(by_name["ff0102"]["n"], 1)       # unbekannt → Hex-Label
        self.assertFalse(by_name["ff0102"]["ambiguous"])
        self.assertIn("0xab?", by_name)                   # mehrdeutig markiert
        self.assertTrue(by_name["0xab?"]["ambiguous"])
        self.assertEqual(by_name["0xab?"]["n"], 1)
        self.assertNotIn("NodeA", by_name)                # keine Willkür-Zuordnung
        self.assertIn("0xab?", d["chains"][0]["label"])

    def test_chain_ordering_and_limits(self):
        """Häufigste Kette zuerst; Limits werden eingehalten."""
        for _ in range(3):
            self._pk(["a7be28", "dead01"])
        self._pk(["dead01", "a7be28"])       # andere Richtung = eigene Kette
        d = path_delivery_stats(self.db.con, self.now - 3600, limit_chain=1)
        self.assertEqual(len(d["chains"]), 1)
        self.assertEqual(d["chains"][0]["label"], "HeinHertz → FremdRel")
        self.assertEqual(d["chains"][0]["n"], 3)

    def test_path_label_helper(self):
        maps = node_variant_maps(self.db.con)
        self.assertEqual(path_label('["a7be28", "dead01"]', maps),
                         "HeinHertz → FremdRel")
        self.assertEqual(path_label(["a7be28"], maps), "HeinHertz")
        self.assertEqual(path_label(None, maps), "")
        self.assertEqual(path_label([], maps), "")
        self.assertEqual(path_label("kein-json", maps), "")


class TestChannelGroupLabel(unittest.TestCase):
    """Label einer Kanal-Gruppe: benannte Gruppen tragen ihren Namen;
    auf Kollisions-Hashes heißt die anonyme Gruppe „0xNN (gemischt)";
    private Namen werden nie sichtbar."""

    def test_named_wins(self):
        self.assertEqual(channel_group_label(0x5A, "#test-bw", {0x5A}),
                         "#test-bw")

    def test_anonymous_on_colliding_hash(self):
        self.assertEqual(channel_group_label(0x5A, None, {0x5A}),
                         "0x5a (gemischt)")

    def test_anonymous_alone_stays_plain(self):
        self.assertEqual(channel_group_label(0x5A, None, set()), "0x5a")

    def test_private_name_invisible(self):
        self.assertEqual(
            channel_group_label(0x5A, "Pinguinkolonie", {0x5A},
                                private={"Pinguinkolonie"}),
            "0x5a (gemischt)")

    def test_no_hash(self):
        self.assertEqual(channel_group_label(None, None, set()), "–")


class TestChannelStats(unittest.TestCase):
    """Gemeinsame Kanal-Aggregation: validierte Pakete im Zeitfenster,
    pro MAC-Name getrennt, nach Paketzahl sortiert (Tie deterministisch)."""

    def test_window_valid_split_and_order(self):
        tmp = tempfile.TemporaryDirectory()
        db = MonitorDB(str(Path(tmp.name) / "t.db"))
        now = time.time()
        rows = [
            # (ts, valid, hash, name, pkey)
            (now - 60, 1, 0x5A, "#test-bw", "p1"),
            (now - 60, 1, 0x5A, "#test-bw", "p1"),
            (now - 60, 1, 0x5A, "#test-bw", "p2"),
            (now - 60, 1, 0x5A, "#karlsruhe", "p3"),
            (now - 60, 1, 0x33, "#selten", "p4"),
            (now - 60, 0, 0x33, "#selten", "p5"),          # invalid → raus
            (now - 200 * 3600, 1, 0x44, "#alt", "p6"),     # außerhalb 168 h
            (now - 60, 1, None, None, "p7"),               # kein Kanal
        ]
        for ts, valid, ch, nm, pk in rows:
            db.insert_packet({"ts": ts, "raw": "00", "valid": valid,
                              "channel_hash": ch, "channel_mac_name": nm,
                              "pkey_hash": pk, "hash_count": 2, "snr": 4.0})
        db.commit()
        out = channel_stats(db.con, now - 168 * 3600)
        self.assertEqual([r["channel_mac_name"] for r in out],
                         ["#test-bw", "#selten", "#karlsruhe"])  # Gleichstand: Hash
        self.assertEqual(out[0]["n"], 3)
        self.assertEqual(out[0]["msgs"], 2)     # p1 doppelt, p2 einfach
        self.assertEqual(out[0]["avg_hops"], 2.0)
        self.assertEqual(out[0]["avg_snr"], 4.0)
        self.assertEqual(out[1]["n"], 1)
        self.assertEqual(out[2]["n"], 1)
        # 720-h-Fenster nimmt #alt auf (Platzierung nach n).
        wide = channel_stats(db.con, now - 720 * 3600)
        self.assertIn("#alt", {r["channel_mac_name"] for r in wide})
        db.close()
        tmp.cleanup()

    def test_packet_basis_not_deduplicated_messages(self):
        """Auch im selben Zeitfenster darf die Rangfolge nicht von
        deduplizierten Meldungen abhängen: #a hat mehr Pakete (3 Kopien
        einer Meldung), #b mehr unterschiedliche Meldungen — Basis ist
        die Paketzahl."""
        tmp = tempfile.TemporaryDirectory()
        db = MonitorDB(str(Path(tmp.name) / "p.db"))
        now = time.time()
        for i in range(3):
            db.insert_packet({"ts": now - 60, "raw": "00", "valid": 1,
                              "channel_hash": 0x0A, "channel_mac_name": "#a",
                              "pkey_hash": "same"})
        for i in range(2):
            db.insert_packet({"ts": now - 60, "raw": "00", "valid": 1,
                              "channel_hash": 0x0B, "channel_mac_name": "#b",
                              "pkey_hash": f"msg{i}"})
        db.upsert_message("same", 0x0A, "#a", now - 60)
        db.upsert_message("msg0", 0x0B, "#b", now - 60)
        db.upsert_message("msg1", 0x0B, "#b", now - 60)
        db.commit()
        out = channel_stats(db.con, now - 3600)
        self.assertEqual(out[0]["channel_mac_name"], "#a")
        self.assertEqual(out[0]["n"], 3)
        self.assertEqual(out[0]["msgs"], 1)
        self.assertEqual(out[1]["msgs"], 2)
        db.close()
        tmp.cleanup()


class TestChannelDaily(unittest.TestCase):
    """Pakete-pro-Tag-Zeitreihe (14 Tage): lückenlos, filterbar, Trend
    letzte 7 Tage vs. Vorwoche."""

    def test_14_day_series_filter_zero_fill_and_trend(self):
        tmp = tempfile.TemporaryDirectory()
        db = MonitorDB(str(Path(tmp.name) / "d.db"))
        today = datetime.now().replace(hour=12, minute=0, second=0, microsecond=0)

        def pk(days_ago, ch, nm, valid=1):
            ts = (today - timedelta(days=days_ago)).timestamp()
            db.insert_packet({"ts": ts, "raw": "00", "valid": valid,
                              "channel_hash": ch, "channel_mac_name": nm,
                              "pkey_hash": f"{nm}-{days_ago}-{ch}"})

        for _ in range(2):
            pk(0, 0x0A, "#a")
        for _ in range(3):
            pk(1, 0x0A, "#a")
        pk(5, 0x0A, "#a")
        for _ in range(2):
            pk(8, 0x0A, "#a")          # Vorwoche
        pk(15, 0x0A, "#a")             # außerhalb 14 Tage
        pk(0, 0x0A, "#a", valid=0)     # invalid → raus
        pk(0, 0x0B, "#b")              # anderer Kanal → raus
        db.commit()

        d = channel_daily(db.con, "channel_hash = ? AND channel_mac_name = ?",
                          [0x0A, "#a"], days=14)
        self.assertEqual(d["days"], 14)
        self.assertEqual(len(d["labels"]), 14)
        self.assertEqual(len(d["data"]), 14)
        self.assertEqual(d["data"][-1], 2)       # heute
        self.assertEqual(d["data"][-2], 3)       # gestern
        self.assertEqual(d["data"][-6], 1)       # vor 5 Tagen
        self.assertEqual(d["data"][-9], 2)       # vor 8 Tagen
        self.assertEqual(d["total"], 8)
        self.assertEqual(d["avg"], 0.6)          # 8 Pakete / 14 Tage
        self.assertEqual(d["last7"], 6)
        self.assertEqual(d["prev7"], 2)
        self.assertEqual(d["trend_pct"], 200.0)
        # andere Gruppe liefert eigene Serie
        b = channel_daily(db.con, "channel_hash = ? AND channel_mac_name = ?",
                          [0x0B, "#b"], days=14)
        self.assertEqual(b["total"], 1)
        self.assertIsNone(b["trend_pct"])
        db.close()
        tmp.cleanup()


class TestParseChannelHash(unittest.TestCase):
    """Link-Hashes sind immer Hex (%02x) — auch wenn sie nur aus Ziffern
    bestehen ('62' = 0x62 #wetter, '81' = 0x81 #wardriving)."""

    def test_digit_only_hex_is_hex(self):
        self.assertEqual(parse_channel_hash("62"), 0x62)
        self.assertEqual(parse_channel_hash("81"), 0x81)
        self.assertEqual(parse_channel_hash("11"), 0x11)
        self.assertEqual(parse_channel_hash("04"), 0x04)

    def test_hex_variants_and_invalid(self):
        self.assertEqual(parse_channel_hash("5a"), 0x5A)
        self.assertEqual(parse_channel_hash("0x5A"), 0x5A)
        self.assertEqual(parse_channel_hash(" 0X62 "), 0x62)
        self.assertIsNone(parse_channel_hash(None))
        self.assertIsNone(parse_channel_hash(""))
        self.assertIsNone(parse_channel_hash("zz"))
        self.assertIsNone(parse_channel_hash("1ff"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
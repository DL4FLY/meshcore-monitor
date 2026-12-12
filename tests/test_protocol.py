"""Protokoll-Tests für Meshcore_Monitor.

Alle Regeln wurden am 11.12.2026 gegen Live-Daten verifiziert (KONTEXT.md 4.7).

tests/vectors.json wurde direkt auf der Pi generiert (read-only) aus:
  * Open_Hop repeater.db  -> echte Pakete + Open_Hops unabhängige Parse-Werte
                             (Cross-Validation unseres Decoders)
  * RemoteTerm companion_2.db -> Messages mit bekanntem transport_code/region
                             + zugehörige Rohpakete (Regions-Vektoren)
"""
import json
import unittest
from pathlib import Path

from meshcore_monitor import channels, decoder, regions

VECTORS = json.loads((Path(__file__).parent / "vectors.json").read_text(encoding="utf-8"))
SEED = Path(__file__).parent.parent / "seed" / "channels-unique.json"

#: Statischer Public-Kanal-Key (Firmware-Konstante; vom Nutzer + Katalog bestätigt)
PUBLIC_KEY16 = bytes.fromhex("8b3387e9c5cdea6ac9e5edbaa115cd72")


class TestDecoderCrossValidation(unittest.TestCase):
    """Echte Pakete dekodieren und mit Open_Hops Parse-Ergebnissen vergleichen."""

    def test_real_packets_match_openhop(self):
        self.assertGreaterEqual(len(VECTORS["packets"]), 8)
        for v in VECTORS["packets"]:
            with self.subTest(type=v["oh_type"], header=v["oh_header"]):
                dp = decoder.decode(v["raw"])
                self.assertTrue(dp.valid, dp.error)
                self.assertEqual(dp.header, int(v["oh_header"], 16))
                self.assertEqual(dp.payload_type, v["oh_type"])
                self.assertEqual(len(dp.payload), v["oh_payload_length"])


class TestRegionVectors(unittest.TestCase):
    """Transport-Code = uint16_LE(tc[0:2]) und Regionen-Auflösung per HMAC."""

    def test_transport_code_and_region(self):
        self.assertGreaterEqual(len(VECTORS["regions"]), 3)
        for v in VECTORS["regions"]:
            with self.subTest(code=v["expected_code"], region=v["expected_region"]):
                dp = decoder.decode(v["raw"])
                self.assertTrue(dp.valid, dp.error)
                self.assertEqual(dp.transport_code1, v["expected_code"])
                got = regions.resolve_region(
                    dp.payload_type, dp.payload, dp.transport_code1,
                    [v["expected_region"]],
                )
                self.assertEqual(got, v["expected_region"])

    def test_wrong_region_does_not_match(self):
        v = VECTORS["regions"][0]
        dp = decoder.decode(v["raw"])
        got = regions.resolve_region(
            dp.payload_type, dp.payload, dp.transport_code1,
            ["de-sued", "nordbaden", "upper-rhine"],
        )
        self.assertIsNone(got)


class TestChannelDerivation(unittest.TestCase):
    """Kanal-Hash-Regel: channel_hash = SHA256(key16)[0], key16 = SHA256(name)[:16]."""

    def test_known_channel_hashes(self):
        expected = {
            "#karlsruhe": 0x5A,
            "#mowas-ka": 0x5A,               # Kollisions-Paar mit #karlsruhe
            "#repeater-admin-ka": 0xD8,
            "#remoteterm": 0xD8,             # Kollisions-Paar
            "#pamina": 0x10,
            "#test": 0xD9,
            "#wetter": 0x62,
            "#ping": 0x28,
            "#ka-pf": 0x3E,
            "#stuttgart": 0xBD,
            "#ettlingen": 0x99,
            "#infra-alert-karlsruhe": 0x99,  # Kollisions-Paar
        }
        for name, h in expected.items():
            with self.subTest(name=name):
                self.assertEqual(channels.channel_hash(name), h)

    def test_public_static_key(self):
        self.assertEqual(channels.channel_hash_from_key16(PUBLIC_KEY16), 0x11)

    def test_mac_verify(self):
        import hashlib
        import hmac as hmac_mod

        key = channels.hashtag_key16("#karlsruhe")
        ct = bytes(range(32))
        mac = hmac_mod.new(key, ct, hashlib.sha256).digest()[:2]
        self.assertTrue(channels.verify_channel_mac(key, mac, ct))
        self.assertFalse(channels.verify_channel_mac(key, b"\x00\x00", ct))

    def test_static_private_key(self):
        """Privater Kanal mit statisch gegebenem Key: Key -> Hash 0xBF (A07,
        vom Netzbetreiter bestätigt) und MAC-Auflösung funktioniert."""
        import hashlib
        import hmac as hmac_mod

        key = bytes.fromhex("24cff805ab5a15e5758b3b290ccc6cfe")
        self.assertEqual(channels.channel_hash_from_key16(key), 0xBF)
        cands = channels.build_key_candidates([], None, {"A07": key.hex()})
        self.assertIn(0xBF, cands)
        ct = bytes(range(16))
        mac = hmac_mod.new(key, ct, hashlib.sha256).digest()[:2]
        self.assertEqual(
            channels.resolve_channel_by_mac(cands[0xBF], mac, ct), "A07")
        # 32-Byte-Key wird auf key16 gekürzt
        cands32 = channels.build_key_candidates([], None,
                                                {"X": (key + bytes(16)).hex()})
        self.assertEqual(cands32[0xBF][0][0], "X")

    def test_catalog_load(self):
        if not SEED.exists():
            self.skipTest("seed/channels-unique.json fehlt")
        cat = channels.load_catalog(SEED)
        self.assertIn(0x11, cat)
        self.assertIn("public", {n for n, _ in cat[0x11]})
        self.assertIn("#stuttgart", {n for n, _ in cat.get(0xBD, [])})
        self.assertIn("#test", {n for n, _ in cat.get(0xD9, [])})


class TestDecoderSynthetic(unittest.TestCase):
    """Struktur-/Grenzfälle ohne echte Funkdaten."""

    def test_grp_data_route1_no_tc(self):
        # header 0x19 = V1, GRP_DATA(6), FLOOD(1); path_len 0; [ch][mac][16B]
        raw = bytes([0x19, 0x00, 0x42, 0xAA, 0xBB]) + bytes(16)
        dp = decoder.decode(raw)
        self.assertTrue(dp.valid, dp.error)
        self.assertEqual(dp.payload_type_name, "GRP_DATA")
        self.assertEqual(dp.route_name, "FLOOD")
        self.assertIsNone(dp.transport_code1)
        self.assertEqual(dp.channel_hash, 0x42)
        self.assertEqual(dp.channel_mac, b"\xaa\xbb")
        self.assertEqual(len(dp.ciphertext), 16)
        self.assertTrue(dp.ct_aligned)

    def test_txt_msg_dest_src(self):
        # header 0x09 = V1, TXT_MSG(2), FLOOD(1); [dst][src][mac][16B]
        raw = bytes([0x09, 0x00, 0xE9, 0x41, 0x11, 0x22]) + bytes(16)
        dp = decoder.decode(raw)
        self.assertTrue(dp.valid, dp.error)
        self.assertEqual(dp.dest_hash, 0xE9)
        self.assertEqual(dp.src_hash, 0x41)
        self.assertEqual(dp.msg_mac, b"\x11\x22")

    def test_invalid_path_hash_code(self):
        # path_len 0xC0 -> Hash-Size-Code 3 = ungültig
        dp = decoder.decode(bytes([0x14, 0, 0, 0, 0, 0xC0, 1, 2, 3]))
        self.assertFalse(dp.valid)
        self.assertIn("hash size", dp.error)

    def test_too_short(self):
        self.assertFalse(decoder.decode(b"").valid)
        self.assertFalse(decoder.decode(bytes([0x14, 0x00])).valid)
        # Route 0 braucht mindestens 7 Bytes
        self.assertFalse(decoder.decode(bytes([0x14, 1, 2, 3, 4])).valid)

    def test_path_overruns_packet(self):
        # path_len 0x3F => 63x1B Hash, Paket aber zu kurz
        dp = decoder.decode(bytes([0x14, 0, 0, 0, 0, 0x3F]) + bytes(10))
        self.assertFalse(dp.valid)
        self.assertIn("overruns", dp.error)

    def test_hex_string_input_and_multi_byte_path(self):
        # Echtes Muster: GRP_TXT mit 2-Byte-Hashes, tc vorhanden
        hexstr = ("14" "abc60000" "46" "bb401deabbcada018db2c2f8"
                  "5ab4ae" + "bb" * 96)  # payload: ch=0x5a, mac=b4ae, ct=96B
        dp = decoder.decode(hexstr)
        self.assertTrue(dp.valid, dp.error)
        self.assertEqual(dp.transport_code1, 0xC6AB)
        self.assertEqual(dp.hash_size, 2)
        self.assertEqual(dp.hops, 6)
        self.assertEqual(dp.path_hex[:3], ["bb40", "1dea", "bbca"])
        self.assertEqual(dp.path_hex[-1], "c2f8")
        self.assertEqual(dp.channel_hash, 0x5A)
        self.assertEqual(len(dp.ciphertext), 96)
        self.assertTrue(dp.ct_aligned)

    def test_three_byte_hashes(self):
        # Region-Vector-Muster: path_len 0x85 => 3B-Hashes
        v = VECTORS["regions"][0]
        dp = decoder.decode(v["raw"])
        self.assertTrue(dp.valid, dp.error)
        self.assertEqual(dp.hash_size, 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
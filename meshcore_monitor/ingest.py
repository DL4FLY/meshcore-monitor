"""MQTT-Ingest: Open_Hop-Observer-Feed abonnieren -> dekodieren -> anreichern
-> SQLite.

Nur Stdlib-Abhängigkeiten bis auf PyYAML (Config); paho-mqtt wird lazy in
``run()`` importiert, damit Module/Tests ohne MQTT-Bibliothek lauffähig bleiben.

Verwendung auf dem Pi::

    python3 -m meshcore_monitor.ingest --config config.yaml
"""
from __future__ import annotations

import argparse
import json
import logging
import threading
import time
from datetime import datetime
from pathlib import Path

from . import advert as advert_mod
from . import channels as ch
from . import decoder, regions
from .db import MonitorDB

log = logging.getLogger("meshcore_monitor.ingest")


def load_config(path: str | Path = "config.yaml") -> dict:
    """Lädt die YAML-Konfiguration (PyYAML nur hier benötigt)."""
    try:
        import yaml
    except ImportError as exc:  # pragma: no cover
        raise SystemExit("PyYAML fehlt — bitte 'pip install -r requirements.txt' ausführen") from exc
    with open(path, "r", encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh) or {}
    if not isinstance(cfg, dict):
        raise SystemExit(f"config.yaml invalid: {path}")
    return cfg


def parse_mqtt_ts(value) -> float:
    """ISO-Zeitstempel aus dem MQTT-Feed -> Epoch; Fallback: jetzt."""
    if isinstance(value, str):
        try:
            return datetime.fromisoformat(value).timestamp()
        except ValueError:
            pass
    if isinstance(value, (int, float)):
        return float(value)
    return time.time()


def _to_float(value):
    try:
        return float(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _to_int(value):
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


class Ingest:
    def __init__(self, cfg: dict, db: MonitorDB):
        self.cfg = cfg
        self.db = db
        ch_cfg = cfg.get("channels") or {}
        self.known_names = list(ch_cfg.get("known") or [])
        self.region_names = list((cfg.get("regions") or {}).get("names")
                                 or regions.DEFAULT_REGIONS)
        self.retention_days = int((cfg.get("database") or {}).get("retention_days", 90))
        self._stop = threading.Event()

        # Hash -> bekannte Kanalnamen UND Key-Kandidaten (für MAC-Auflösung).
        # MAC = kryptografischer Beweis, welcher Kanal ein Paket gemeint hat —
        # löst Hash-Kollisionen exakt (gleiches Verfahren wie der Companion).
        self.hash_names: dict[int, list[str]] = {}
        self.key_candidates: dict[int, list[tuple[str, bytes]]] = {}
        pub_hex = ch_cfg.get("public_key16")
        pub_key = None
        if pub_hex:
            try:
                pub_key = bytes.fromhex(str(pub_hex))
            except ValueError:
                log.warning("public_key16 ist ungültiges Hex")
        static = self._parse_static_keys(ch_cfg.get("static"))
        self._pub_key = pub_key
        self._static = static
        self._base_names = list(self.known_names)
        self._runtime_names: list[str] = []
        # Community-Katalog (features.catalog_path, CC0): Hashtag-Namen
        # dienen als zusätzliche MAC-Kandidaten — so lösen sich Kanäle auf,
        # die nicht kuratiert in channels.known stehen (z. B. Nachbar-
        # regionen wie #rastatt). Die Anzeigelisten bleiben davon unberührt.
        self._catalog_names: list[str] = []
        cat_path = (cfg.get("features") or {}).get("catalog_path")
        if cat_path and Path(cat_path).exists():
            try:
                cat = ch.load_catalog(cat_path)
                self._catalog_names = sorted(
                    {n for cands in cat.values() for n, _ in cands
                     if n.startswith("#")})
                log.info("Kanal-Katalog: %d Hashtag-Namen als MAC-Kandidaten",
                         len(self._catalog_names))
            except (OSError, ValueError):
                log.warning("Kanal-Katalog nicht lesbar: %s", cat_path)
        self._rebuild_candidates()
        self.refresh_runtime_channels()

    def _rebuild_candidates(self) -> None:
        """Baut key_candidates + hash_names neu auf.

        key_candidates = kuratierte Namen + Runtime-Namen + Katalog
        (für die MAC-Auflösung). hash_names (Anzeige/JSON) bleibt auf
        kuratierte + Runtime-Namen beschränkt, damit der Katalog die
        Listen nicht flutet."""
        self.known_names = list(dict.fromkeys(
            self._base_names + self._runtime_names))
        label_set = set(self.known_names)
        all_names = list(dict.fromkeys(
            self.known_names + self._catalog_names))
        self.key_candidates = ch.build_key_candidates(
            all_names, self._pub_key, self._static)
        self.hash_names = {h: [n for n, _ in cands if n in label_set]
                           for h, cands in self.key_candidates.items()}

    def refresh_runtime_channels(self) -> int:
        """Nimmt im Betrieb (Web-UI /channels) ergänzte Kanalnamen auf —
        ohne Service-Neustart. Der Housekeeping-Loop ruft die Methode
       .periodisch auf; neu aufgelöst wird sofort (nächste Pakete), Altdaten
        per Backfill (UI löst beim Ergänzen schonmal nach)."""
        try:
            rt = self.db.list_runtime_channels()
        except Exception:                      # DB noch nicht bereit etc.
            return 0
        if rt == self._runtime_names:
            return 0
        self._runtime_names = rt
        self._rebuild_candidates()
        log.info("Kanalnamen (Betrieb) aktualisiert: %d Namen gesamt",
                 len(self.known_names))
        return 1

    @staticmethod
    def _parse_static_keys(raw) -> dict[str, bytes]:
        """channels.static: {Name: key-hex} -> {Name: key16}; Warnt bei Müll."""
        out: dict[str, bytes] = {}
        for name, k in (raw or {}).items():
            try:
                kb = bytes.fromhex(str(k))
            except (ValueError, AttributeError):
                log.warning("statischer Kanal-Key '%s' ist ungültiges Hex", name)
                continue
            if len(kb) not in (16, 32):
                log.warning("Kanal-Key '%s' hat %d Bytes (erwartet 16/32)",
                            name, len(kb))
                continue
            out[str(name)] = kb
        return out

    # ---------------- Verarbeitung ----------------

    def process_packet(self, data: dict) -> dict:
        """Verarbeitet eine MQTT-Packet-Meldung; legt Zeile in `packets` an
        und aggregiert Kanal-Meldungen. Gibt den gespeicherten Record zurück
        (für Tests/Diagnose)."""
        ts = parse_mqtt_ts(data.get("timestamp"))
        raw = data.get("raw") or ""
        rec: dict = {
            "ts": ts, "raw": raw,
            "snr": _to_float(data.get("SNR")), "rssi": _to_float(data.get("RSSI")),
            "score": _to_float(data.get("score")), "duration": _to_int(data.get("duration")),
            "pkey_hash": data.get("hash"),
        }

        dp = decoder.decode(raw) if raw else None
        if dp is None:
            rec.update(valid=False, decode_error="kein raw-Feld")
        elif not dp.valid:
            rec.update(valid=False, decode_error=dp.error,
                       header=dp.header, ptype=dp.payload_type)
        else:
            rec.update(
                valid=True, ptype=dp.payload_type, type_name=dp.payload_type_name,
                route=dp.route_type, header=dp.header, tc1=dp.transport_code1,
                tc2=dp.transport_code2, hash_size=dp.hash_size,
                hash_count=dp.hash_count, path=dp.path_hex,
                upstream=dp.path_hex[-1] if dp.path_hex else None,
                dest_hash=dp.dest_hash, src_hash=dp.src_hash,
                decoded_json=json.dumps({
                    "payload_type": dp.payload_type_name,
                    "route": dp.route_name, "hops": dp.hops,
                    "hash_size": dp.hash_size, "path": dp.path_hex,
                    "channel_hash": dp.channel_hash,
                    "channel_mac": dp.channel_mac.hex() if dp.channel_mac else None,
                    "ct_len": len(dp.ciphertext) if dp.ciphertext is not None else None,
                    "ct_aligned": dp.ct_aligned,
                }, ensure_ascii=False),
            )

            # Kanal-Zuordnung (GRP_TXT/GRP_DATA): Kandidaten + MAC-Auflösung
            if dp.payload_type in decoder.PAYLOAD_TYPES_GROUP and dp.channel_hash is not None:
                rec["channel_hash"] = dp.channel_hash
                cands = self.key_candidates.get(dp.channel_hash, [])
                names = [n for n, _ in cands]
                rec["channel_names"] = json.dumps(names, ensure_ascii=False)
                exact = None
                mac_failed = False
                if dp.channel_mac and dp.ciphertext:
                    exact = ch.resolve_channel_by_mac(
                        cands, dp.channel_mac, dp.ciphertext)
                    if exact:
                        rec["channel_mac_name"] = exact
                    else:
                        # MAC vorhanden, aber kein bekannter Key passt →
                        # bewiesener Fremd-Kanal (Hash-Kollision!)
                        mac_failed = True

                # Regionen-Auflösung über Transport-Code
                if dp.transport_code1 is not None:
                    rec["region"] = regions.resolve_region(
                        dp.payload_type, dp.payload, dp.transport_code1,
                        self.region_names) or ""

                # Meldung aggregieren (Dedup über Open_Hops packet_hash).
                # Benennungs-Prinzip (MAC-Gate): MAC da + kein Treffer =
                # fremder Kanal → kein Name (kein names[0]-Fallback!).
                # Erst ohne MAC greift Best-Effort über den Hash — dann
                # aber nur bei genau einem Kandidaten (keine 50/50-Wette).
                if rec.get("pkey_hash"):
                    if exact:
                        msg_name = exact
                    elif mac_failed:
                        msg_name = None
                    else:
                        msg_name = names[0] if len(names) == 1 else None
                    self.db.upsert_message(
                        rec["pkey_hash"], dp.channel_hash,
                        msg_name, ts,
                        snr=rec["snr"], hops=dp.hops,
                        region=rec.get("region") or None,
                        path_root=rec.get("upstream") or None,
                    )

            # ADVERT -> Knotentabelle
            if dp.payload_type == 4:
                adv = advert_mod.parse_advert(dp.payload)
                if adv.valid:
                    rec["advert_name"] = adv.name
                    rec["advert_pubkey"] = adv.pubkey_hex
                    self.db.upsert_advert_node(adv, ts, snr=rec["snr"], rssi=rec["rssi"])
                else:
                    rec["decode_error"] = f"advert: {adv.error}"

        self.db.insert_packet(rec)
        return rec

    def process_status(self, data: dict) -> None:
        self.db.insert_status(parse_mqtt_ts(data.get("timestamp")), data)
        self.db.commit()

    # ---------------- MQTT ----------------

    def _on_connect(self, client, userdata, flags, reason_code, properties=None):
        if reason_code not in (0, mqtt_ok := 0) and int(reason_code) != 0:
            log.error("MQTT-Verbindung abgelehnt: %s", reason_code)
            return
        for topic in (self.cfg.get("mqtt") or {}).get("topics", []):
            client.subscribe(topic)
            log.info("Abonniert: %s", topic)

    def _on_message(self, client, userdata, msg):
        try:
            data = json.loads(msg.payload)
            if msg.topic.endswith("/packets"):
                self.process_packet(data)
            elif msg.topic.endswith("/status"):
                self.process_status(data)
        except Exception:
            log.exception("Fehler beim Verarbeiten von %s", msg.topic)

    def _housekeeping_loop(self):
        """Periodisch: DB-Commit (gibt die Schreibsperre frei, auch bei
        wenig Pakettraffic — sonst blockiert z. B. enrich; 20 s halten das
        Sperrfenster unterhalb von enrichs 30-s-Busy-Timeout) + stündlich
        Retention-Cleanup."""
        last_cleanup = time.monotonic()
        while not self._stop.wait(20):
            try:
                self.db.commit()
                self.refresh_runtime_channels()
                now = time.monotonic()
                if now - last_cleanup >= 3600:
                    deleted = self.db.cleanup(self.retention_days)
                    if deleted:
                        log.info("Retention: %d alte Pakete gelöscht", deleted)
                    last_cleanup = now
            except Exception:
                log.exception("Housekeeping-Fehler")

    def run(self):
        import paho.mqtt.client as mqtt  # lazy: Tests laufen ohne paho

        mqtt_cfg = self.cfg.get("mqtt") or {}
        host = mqtt_cfg.get("host", "127.0.0.1")
        port = int(mqtt_cfg.get("port", 1883))
        client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2,
                             client_id="meshcore-monitor")
        client.on_connect = self._on_connect
        client.on_message = self._on_message
        client.reconnect_delay_set(min_delay=2, max_delay=60)
        threading.Thread(target=self._housekeeping_loop, daemon=True).start()
        log.info("Verbinde mit MQTT %s:%s ...", host, port)
        client.connect(host, port, keepalive=60)
        try:
            client.loop_forever()
        except KeyboardInterrupt:
            log.info("Beende auf Signal")
        finally:
            self._stop.set()
            self.db.close()


def main(argv=None):
    ap = argparse.ArgumentParser(description="Meshcore_Monitor MQTT-Ingest")
    ap.add_argument("--config", default="config.yaml")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(name)s %(levelname)s %(message)s",
    )
    cfg = load_config(args.config)
    db = MonitorDB((cfg.get("database") or {}).get("path", "data/monitor.db"))
    ingest = Ingest(cfg, db)
    log.info("Ingest bereit (Kanal-Namen: %d, Regionen: %d)",
             len(ingest.hash_names), len(ingest.region_names))
    ingest.run()


if __name__ == "__main__":
    main()
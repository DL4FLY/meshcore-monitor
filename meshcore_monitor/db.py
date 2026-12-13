"""SQLite-Speicher für Meshcore_Monitor.

Tabellen:
    packets  — jedes gehörte Rohpaket (decoded + angereichert), Retention-basiert
    nodes    — Knotentabelle aus ADVERTs (Pubkey, Name, GPS, Snr/Rssi-Historie der
               letzten Adverts; hash1/2/3 zur Auflösung von Pfad-Hashes)
    messages — deduplizierten Kanal-Meldungen (packet_hash + channel_hash),
               mit Kopien/Zähler, Hops min/max, SNR best/worst, Regionen, Pfadwurzeln
    status   — Observer-Status-Heartbeats (noise floor, Airtime, Uptime, …)
    changes  — manuelles Change-Log (Änderungen an Repeatern als Annotationen)
"""
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS packets (
    id            INTEGER PRIMARY KEY,
    ts            REAL NOT NULL,
    raw           TEXT NOT NULL,
    valid         INTEGER NOT NULL DEFAULT 0,
    decode_error  TEXT,
    ptype         INTEGER,
    type_name     TEXT,
    route         INTEGER,
    header        INTEGER,
    tc1           INTEGER,
    tc2           INTEGER,
    hash_size     INTEGER,
    hash_count    INTEGER,
    path          TEXT,
    upstream      TEXT,
    snr           REAL,
    rssi          REAL,
    score         REAL,
    duration      INTEGER,
    pkey_hash     TEXT,
    channel_hash  INTEGER,
    channel_names TEXT,
    channel_mac_name TEXT,
    region        TEXT,
    dest_hash     INTEGER,
    src_hash      INTEGER,
    advert_name   TEXT,
    advert_pubkey TEXT,
    decoded_json  TEXT
);
CREATE INDEX IF NOT EXISTS ix_packets_ts      ON packets(ts);
CREATE INDEX IF NOT EXISTS ix_packets_ptype   ON packets(ptype);
CREATE INDEX IF NOT EXISTS ix_packets_channel ON packets(channel_hash);
CREATE INDEX IF NOT EXISTS ix_packets_pkey    ON packets(pkey_hash);

CREATE TABLE IF NOT EXISTS nodes (
    hash3          TEXT PRIMARY KEY,
    hash2          TEXT,
    hash1          INTEGER,
    pubkey         TEXT NOT NULL,
    name           TEXT,
    node_type      INTEGER,
    node_type_name TEXT,
    lat            REAL,
    lon            REAL,
    first_seen     REAL,
    last_seen      REAL,
    advert_count   INTEGER NOT NULL DEFAULT 0,
    last_snr       REAL,
    last_rssi      REAL
);
CREATE INDEX IF NOT EXISTS ix_nodes_hash2 ON nodes(hash2);
CREATE INDEX IF NOT EXISTS ix_nodes_hash1 ON nodes(hash1);

CREATE TABLE IF NOT EXISTS messages (
    pkey_hash    TEXT NOT NULL,
    channel_hash INTEGER NOT NULL,
    channel_name TEXT,
    first_ts     REAL,
    last_ts      REAL,
    copies       INTEGER NOT NULL DEFAULT 1,
    snr_best     REAL,
    snr_worst    REAL,
    hops_min     INTEGER,
    hops_max     INTEGER,
    regions      TEXT,
    path_roots   TEXT,
    sender_name  TEXT,
    text         TEXT,
    PRIMARY KEY (pkey_hash, channel_hash)
);

CREATE TABLE IF NOT EXISTS status (
    id               INTEGER PRIMARY KEY,
    ts               REAL,
    origin           TEXT,
    online           TEXT,
    noise_floor      REAL,
    uptime_secs      REAL,
    packets_sent     INTEGER,
    packets_received INTEGER,
    errors           INTEGER,
    utilization      REAL,
    radio            TEXT,
    model            TEXT,
    firmware         TEXT,
    json             TEXT
);
CREATE INDEX IF NOT EXISTS ix_status_ts ON status(ts);

CREATE TABLE IF NOT EXISTS changes (
    id     INTEGER PRIMARY KEY,
    ts     REAL NOT NULL,
    target TEXT,
    note   TEXT NOT NULL,
    author TEXT
);
CREATE TABLE IF NOT EXISTS channel_names (
    name     TEXT PRIMARY KEY,
    added_at REAL NOT NULL
);
"""


def _merge_json_list(old_json: str | None, new) -> str:
    try:
        items = json.loads(old_json) if old_json else []
        if not isinstance(items, list):
            items = []
    except (ValueError, TypeError):
        items = []
    if new is not None and new != "" and new not in items:
        items.append(new)
    return json.dumps(items)


def _merge_num(old, new, best: bool = True):
    if new is None:
        return old
    if old is None:
        return new
    return max(old, new) if best else min(old, new)


class MonitorDB:
    def __init__(self, path: str | Path):
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        # check_same_thread=False: Housekeeping-Thread committet periodisch;
        # SQLite läuft im serialized mode, gleichzeitige Nutzung ist safe.
        self.con = sqlite3.connect(str(p), timeout=30.0,
                                   check_same_thread=False)
        self.con.row_factory = sqlite3.Row
        self.con.execute("PRAGMA journal_mode=WAL")
        self.con.execute("PRAGMA synchronous=NORMAL")
        self.con.executescript(SCHEMA)
        self._migrate()
        self.con.commit()
        self._since_commit = 0
        self._last_commit = time.monotonic()

    def _migrate(self) -> None:
        """Spalte nachziehen, wenn die DB von einer älteren Version stammt."""
        cols = {r["name"] for r in self.con.execute("PRAGMA table_info(packets)")}
        if "channel_mac_name" not in cols:
            self.con.execute("ALTER TABLE packets ADD COLUMN channel_mac_name TEXT")

    # ---------------- packets ----------------

    def insert_packet(self, rec: dict) -> None:
        self.con.execute(
            """INSERT INTO packets (ts, raw, valid, decode_error, ptype, type_name,
                 route, header, tc1, tc2, hash_size, hash_count, path, upstream,
                 snr, rssi, score, duration, pkey_hash, channel_hash, channel_names,
                 channel_mac_name, region, dest_hash, src_hash, advert_name,
                 advert_pubkey, decoded_json)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                rec.get("ts"), rec.get("raw", ""), int(bool(rec.get("valid"))),
                rec.get("decode_error"), rec.get("ptype"), rec.get("type_name"),
                rec.get("route"), rec.get("header"), rec.get("tc1"), rec.get("tc2"),
                rec.get("hash_size"), rec.get("hash_count"),
                json.dumps(rec.get("path") or []), rec.get("upstream"),
                rec.get("snr"), rec.get("rssi"), rec.get("score"), rec.get("duration"),
                rec.get("pkey_hash"), rec.get("channel_hash"), rec.get("channel_names"),
                rec.get("channel_mac_name"), rec.get("region"), rec.get("dest_hash"),
                rec.get("src_hash"), rec.get("advert_name"), rec.get("advert_pubkey"),
                rec.get("decoded_json"),
            ),
        )
        self._maybe_commit()

    # ---------------- nodes ----------------

    def upsert_advert_node(self, adv, ts: float, snr=None, rssi=None) -> None:
        row = self.con.execute(
            "SELECT advert_count, first_seen, name FROM nodes WHERE hash3=?",
            (adv.hash3,),
        ).fetchone()
        if row is None:
            self.con.execute(
                """INSERT INTO nodes (hash3, hash2, hash1, pubkey, name, node_type,
                     node_type_name, lat, lon, first_seen, last_seen, advert_count,
                     last_snr, last_rssi)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,1,?,?)""",
                (adv.hash3, adv.hash2, adv.hash1, adv.pubkey_hex, adv.name,
                 adv.node_type, adv.node_type_name, adv.latitude, adv.longitude,
                 ts, ts, snr, rssi),
            )
        else:
            self.con.execute(
                """UPDATE nodes SET pubkey=?,
                     name=COALESCE(?, name),
                     node_type=COALESCE(?, node_type),
                     node_type_name=COALESCE(?, node_type_name),
                     lat=COALESCE(?, lat), lon=COALESCE(?, lon),
                     last_seen=?, advert_count=advert_count+1,
                     last_snr=COALESCE(?, last_snr), last_rssi=COALESCE(?, last_rssi)
                   WHERE hash3=?""",
                (adv.pubkey_hex, adv.name, adv.node_type, adv.node_type_name,
                 adv.latitude, adv.longitude, ts, snr, rssi, adv.hash3),
            )
        self._maybe_commit()

    # ---------------- Kanalnamen im Betrieb (Tabelle channel_names) ----

    def list_runtime_channels(self) -> list[str]:
        """Im Betrieb (Web-UI) ergänzte Kanalnamen, in Eingabe-Reihenfolge."""
        return [r[0] for r in self.con.execute(
            "SELECT name FROM channel_names ORDER BY added_at")]

    def add_runtime_channel(self, name: str) -> bool:
        """Ergänzt einen Kanalnamen (Hashtag-Ableitung happens in ingest);
        False, wenn er schon vorhanden ist."""
        cur = self.con.execute(
            "INSERT OR IGNORE INTO channel_names (name, added_at) VALUES (?, ?)",
            (name, time.time()))
        self.commit()
        return cur.rowcount > 0

    def remove_runtime_channel(self, name: str) -> bool:
        cur = self.con.execute("DELETE FROM channel_names WHERE name = ?",
                               (name,))
        self.commit()
        return cur.rowcount > 0

    def active_channel_names(self, since: float) -> set[str]:
        """MAC-aufgelöste Kanalnamen mit Paketen seit `since` (ts-Sekunden).

        Anzeige-Filter für /channels: Konfig-Namen ohne Verkehr im
        Zeitfenster werden ausgeblendet. Die MAC-Auflösung bleibt
        unberührt — alle bekannten Namen bleiben Kandidaten.
        """
        return {r[0] for r in self.con.execute(
            "SELECT DISTINCT channel_mac_name FROM packets"
            " WHERE channel_mac_name IS NOT NULL AND ts > ?", (since,))}

    def resolve_node_name(self, path_hash_hex: str) -> str | None:
        """Löst einen Pfad-Hash (1–3 Byte Hex) über die Knotentabelle auf."""
        n = len(path_hash_hex)
        col = {2: "hash2", 3: "hash3"}.get(n)
        if col:
            row = self.con.execute(
                f"SELECT name FROM nodes WHERE {col}=? AND name IS NOT NULL LIMIT 1",
                (path_hash_hex,),
            ).fetchone()
            return row["name"] if row else None
        if n == 2 * 1:  # 1 Byte = 2 Hex-Zeichen
            row = self.con.execute(
                "SELECT name FROM nodes WHERE hash1=? AND name IS NOT NULL LIMIT 1",
                (int(path_hash_hex, 16),),
            ).fetchone()
            return row["name"] if row else None
        return None

    # ---------------- messages ----------------

    def upsert_message(self, pkey_hash: str, channel_hash: int, channel_name: str | None,
                       ts: float, snr=None, hops: int | None = None,
                       region: str | None = None, path_root: str | None = None) -> None:
        row = self.con.execute(
            "SELECT * FROM messages WHERE pkey_hash=? AND channel_hash=?",
            (pkey_hash, channel_hash),
        ).fetchone()
        if row is None:
            self.con.execute(
                """INSERT INTO messages (pkey_hash, channel_hash, channel_name,
                     first_ts, last_ts, copies, snr_best, snr_worst, hops_min,
                     hops_max, regions, path_roots)
                   VALUES (?,?,?,?,?,1,?,?,?,?,?,?)""",
                (pkey_hash, channel_hash, channel_name, ts, ts, snr, snr,
                 hops, hops,
                 _merge_json_list(None, region), _merge_json_list(None, path_root)),
            )
        else:
            self.con.execute(
                """UPDATE messages SET
                     channel_name=COALESCE(?, channel_name),
                     last_ts=?, copies=copies+1,
                     snr_best=?, snr_worst=?,
                     hops_min=?, hops_max=?,
                     regions=?, path_roots=?
                   WHERE pkey_hash=? AND channel_hash=?""",
                (channel_name, max(row["first_ts"] or ts, ts),
                 _merge_num(row["snr_best"], snr, True),
                 _merge_num(row["snr_worst"], snr, False),
                 _merge_num(row["hops_min"], hops, False),
                 _merge_num(row["hops_max"], hops, True),
                 _merge_json_list(row["regions"], region),
                 _merge_json_list(row["path_roots"], path_root),
                 pkey_hash, channel_hash),
            )
        self._maybe_commit()

    # ---------------- status / changes ----------------

    def set_message_channel_name(self, pkey_hash: str, channel_hash: int,
                                 name: str) -> None:
        """Backfill: exakte Kanal-Zuordnung per MAC für eine Meldung setzen."""
        self.con.execute(
            "UPDATE messages SET channel_name=? WHERE pkey_hash=? AND channel_hash=?",
            (name, pkey_hash, channel_hash),
        )

    def insert_status(self, ts: float, data: dict) -> None:
        stats = data.get("stats") or {}
        # Noise-Floor sanieren: Live-Beobachtung zeigte Glitches (0 dBm, -34) —
        # physikalisch unplausibel (>= -80 dBm) → als NULL werfen.
        nf = stats.get("noise_floor")
        try:
            nf = float(nf) if nf is not None else None
            if nf is not None and nf >= -80:
                nf = None
        except (TypeError, ValueError):
            nf = None
        self.con.execute(
            """INSERT INTO status (ts, origin, online, noise_floor, uptime_secs,
                 packets_sent, packets_received, errors, utilization, radio, model,
                 firmware, json)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (ts, data.get("origin"), data.get("status"),
             nf, stats.get("uptime_secs"),
             stats.get("packets_sent"), stats.get("packets_received"),
             stats.get("errors"), stats.get("utilization_percent"),
             data.get("radio"), data.get("model"),
             data.get("firmware_version"), json.dumps(data)),
        )
        self._maybe_commit()

    def add_change(self, target: str, note: str, ts: float | None = None,
                   author: str = "") -> int:
        cur = self.con.execute(
            "INSERT INTO changes (ts, target, note, author) VALUES (?,?,?,?)",
            (ts or time.time(), target, note, author),
        )
        self.con.commit()
        return cur.lastrowid

    def list_changes(self, limit: int = 100) -> list[sqlite3.Row]:
        return self.con.execute(
            "SELECT * FROM changes ORDER BY ts DESC LIMIT ?", (limit,)
        ).fetchall()

    # ---------------- maintenance ----------------

    def cleanup(self, retention_days: int) -> int:
        cutoff = time.time() - retention_days * 86400
        cur = self.con.execute("DELETE FROM packets WHERE ts < ?", (cutoff,))
        self.con.commit()
        return cur.rowcount

    def _maybe_commit(self) -> None:
        self._since_commit += 1
        now = time.monotonic()
        # Zeitbasiert zusätzlich: bei wenig Traffic sonst Minuten sperren
        if self._since_commit >= 50 or now - self._last_commit >= 60:
            self.con.commit()
            self._since_commit = 0
            self._last_commit = now

    def commit(self) -> None:
        self.con.commit()
        self._since_commit = 0
        self._last_commit = time.monotonic()

    def close(self) -> None:
        try:
            self.commit()
            self.con.close()
        except sqlite3.Error:
            pass
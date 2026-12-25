"""Statischer öffentlicher Snapshot (Variante A: Snapshot-Push).

ERLASS/PRIVACY — Whitelist-Export:
    Dieses Modul schreibt NUR Aggregat-Daten in die export/
    -Kanäle: Kanal-/Region-/Typ-Zählungen, Hops, SNR-Statistik, Matrix
    Kanal×Region, Knotennamen+GPS (offene Adverts), Observer-Status.
    Rohpakete, Einzelmeldungen, Absendernamen und Paketinhalte verlassen
    den Pi zu NEVER. Die SQL-Queries unten sind die Whitelist — wer neue
    Felder aufnimmt, muss sicherstellen, dass es Aggregate sind.

Ausgabe:
    export/index.html  — self-contained (Inline-CSS, Chart.js per CDN)
    export/data.json   — dieselben Zahlen als JSON (für WP-Einbettung)

Push (nur ausgehend, NAT-freundlich):
    python3 -m meshcore_monitor.export --config config.yaml --push
    SFTP via Paramiko (Passwort oder Key, z. B. Ionos-Webhosting) oder
    rsync (VPS). Paramiko wird lazy importiert — Tests laufen ohne es.

Abschaltbar (drei Stufen, siehe docs/export.md):
    export.enabled: false        — kompletter Aus (kein Snapshot, kein Push)
    export.target.method: none   — nur ohne Upload (Snapshot bleibt lokal)
    Timer deaktivieren           — systemctl disable --now …-export.timer

Cron/Timer auf dem Pi: alle 15 min (siehe deploy/meshcore-monitor-export.*).
"""
from __future__ import annotations

import argparse
import json
import logging
import subprocess
import time
from datetime import datetime
from pathlib import Path

from .analysis import (channel_daily, channel_stats, origin_stats,
                       packet_snr_values, path_delivery_stats, snr_histogram,
                       station_stats)
from .db import MonitorDB
from .ingest import load_config

log = logging.getLogger("meshcore_monitor.export")

TEMPLATE = Path(__file__).parent / "templates" / "export.html"


# ---------------------------------------------------------------- queries

def _exact_names(con, private_names=frozenset()) -> dict[int, str]:
    """Dominanter MAC-aufgelöster Kanalname je Hash-Byte.

    Private (statische) Kanäle werden übersprungen — ihr Name darf nie in
    den öffentlichen Export. Ein Hash mit nur privatem Traffic bleibt daher
    anonym (0xNN); ein Mix aus privat + öffentlich zeigt den öffentlichen
    Namen (den dominanten Nicht-privaten)."""
    out: dict[int, str] = {}
    rows = con.execute(
        """SELECT channel_hash, channel_mac_name, COUNT(*) n FROM packets
           WHERE channel_mac_name IS NOT NULL
           GROUP BY channel_hash, channel_mac_name
           ORDER BY channel_hash, n DESC""").fetchall()
    for r in rows:
        if r["channel_mac_name"] in private_names:
            continue
        out.setdefault(r["channel_hash"], r["channel_mac_name"])
    return out


def _channel_groups(con, since, priv_set, limit):
    """Kanal-Gruppen für ein Zeitfenster: dieselbe Aggregation wie die
    lokalen Seiten (`analysis.channel_stats`: validierte Pakete, pro
    MAC-Name, deterministische Sortierung). Private Namen bleiben anonym;
    anonyme Pakete auf einem benannten Hash werden als „0xNN (gemischt)"
    ausgewiesen. Roh-Namen tauchen bewusst nirgends auf."""
    rows = channel_stats(con, since, limit=limit)
    named = {r["channel_hash"] for r in rows
             if r["channel_mac_name"] and r["channel_mac_name"] not in priv_set}
    out = []
    for r in rows:
        d = {k: r[k] for k in ("channel_hash", "n", "msgs",
                               "avg_hops", "avg_snr")}
        nm = r["channel_mac_name"]
        nm = nm if (nm and nm not in priv_set) else None
        d["name"] = nm
        d["resolved"] = bool(nm)
        if nm:
            d["label"] = nm
        elif r["channel_hash"] in named:
            d["label"] = f"0x{r['channel_hash']:02x} (gemischt)"
        else:
            # Anonyme Gruppen tragen NIE einen Namen — auch nicht den
            # historisch dominanten (das erzeugte verwirrende Labels wie
            # „#78 (unbek.)").
            d["label"] = f"0x{r['channel_hash']:02x}"
        out.append(d)
    return out


def _node_name_map(con) -> tuple[dict, dict, dict]:
    rows = con.execute(
        "SELECT hash1, hash2, hash3, name FROM nodes WHERE name IS NOT NULL"
    ).fetchall()
    m3 = {r["hash3"]: r["name"] for r in rows}
    m2 = {}
    m1 = {}
    for r in rows:
        if r["hash2"]:
            m2.setdefault(r["hash2"], r["name"])
        if r["hash1"] is not None:
            m1.setdefault(f"{r['hash1']:02x}", r["name"])
    return m3, m2, m1


def collect(db_path: str | Path, hours: int = 168, private_names=None) -> dict:
    """Baut den Export-Datensatz (rein агреgiert — siehe Modul-Docstring)."""
    con = sqlite_connect(db_path)
    now = time.time()
    since = now - hours * 3600
    day = now - 86400
    m3, m2, m1 = _node_name_map(con)

    def resolve(h):
        return m3.get(h) or m2.get(h) or m1.get((h or "")[:2]) or (h[:6] if h else None)

    data: dict = {
        "generated": datetime.now().strftime("%d.%m.%Y %H:%M"),
        "window_hours": hours,
    }

    data["totals"] = dict(con.execute(
        """SELECT COUNT(*) packets_24h FROM packets
           WHERE ts > ?""", (day,)).fetchone())
    data["totals"]["packets_window"] = con.execute(
        "SELECT COUNT(*) n FROM packets WHERE ts > ?", (since,)).fetchone()["n"]
    data["totals"]["nodes"] = con.execute("SELECT COUNT(*) n FROM nodes").fetchone()["n"]

    st = con.execute(
        """SELECT * FROM status WHERE noise_floor IS NULL OR noise_floor < -80
           ORDER BY id DESC LIMIT 1""").fetchone()
    data["observer"] = {
        "origin": st["origin"] if st else None,
        "online": st["online"] if st else None,
        "noise_floor": st["noise_floor"] if st else None,
        "packets_received": st["packets_received"] if st else None,
        "as_of": datetime.fromtimestamp(st["ts"]).strftime("%d.%m. %H:%M") if st else None,
    }

    data["hourly"] = [dict(r) for r in con.execute(
        """SELECT strftime('%d.%m. %H:00', ts, 'unixepoch', 'localtime') h,
                  COUNT(*) n
           FROM packets WHERE ts > ? GROUP BY h ORDER BY MIN(ts)""",
        (now - 2 * 86400,)).fetchall()]

    data["types"] = [dict(r) for r in con.execute(
        """SELECT type_name, COUNT(*) n, ROUND(AVG(hash_count),1) avg_hops
           FROM packets WHERE ts > ? AND valid=1 AND type_name IS NOT NULL
           GROUP BY type_name ORDER BY n DESC""", (since,)).fetchall()]

    # Kanal-Übersicht: PRO MAC-NAME getrennt (Kollisions-Auflösung —
    # Nutzer-Wunsch 12.12.); Details siehe _channel_groups().
    priv_set = frozenset(private_names or ())
    data["channels"] = _channel_groups(con, since, priv_set, 30)
    tot_ch = sum(c["n"] for c in data["channels"]) or 1
    for c in data["channels"]:
        c["pct"] = round(100 * c["n"] / tot_ch, 1)
        nm = c.get("name")
        if nm:
            w, a = "channel_hash = ? AND channel_mac_name = ?", [c["channel_hash"], nm]
        else:
            w, a = "channel_hash = ?", [c["channel_hash"]]
        c["daily"] = channel_daily(con, where=w, args=a, days=14)

    # Kompakt-Widget (Einbettung auf Homepages): 24-h-Paketezähler +
    # Donut-Daten Paketarten/Kanäle im GLEICHEN Fenster wie der Snapshot
    # (data["types"]/data["channels"]) — damit die Homepage nicht einen
    # anderen Spitzenkanal nennt als die öffentliche Auswertung.
    data["widget"] = {
        "packets_24h": data["totals"]["packets_24h"],
        "types": [{"type_name": t["type_name"], "n": t["n"]}
                  for t in data["types"][:10]],
        "channels": _channel_groups(con, since, priv_set, 10),
    }

    data["regions"] = [dict(r) for r in con.execute(
        """SELECT region, COUNT(*) n FROM packets
           WHERE ts > ? AND region != '' AND region IS NOT NULL
           GROUP BY region ORDER BY n DESC""", (since,)).fetchall()]

    data["hops"] = [dict(r) for r in con.execute(
        """SELECT COALESCE(hash_count,0) h, COUNT(*) n FROM packets
           WHERE ts > ? AND valid=1 GROUP BY h ORDER BY h""", (since,)).fetchall()]

    # Matrix Kanal×Region — Zeilen PRO MAC-Name (wie data["channels"]:
    # Kollisionen getrennt; anonym = „0xNN", mit benannten Geschwistern
    # „0xNN (gemischt)"), Zellen je Region (nur Transport-Flood-Pakete
    # tragen einen Region-Code). Private Namen bleiben anonym.
    cells: dict[tuple, dict[str, int]] = {}
    reg_tot: dict[str, int] = {}
    for r in con.execute(
            """SELECT channel_hash, channel_mac_name, region, COUNT(*) n
               FROM packets
               WHERE ts > ? AND valid=1 AND channel_hash IS NOT NULL
                 AND region != '' AND region IS NOT NULL
               GROUP BY channel_hash, channel_mac_name, region""",
            (since,)).fetchall():
        h = r["channel_hash"]
        nm = r["channel_mac_name"]
        nm = nm if (nm and nm not in priv_set) else None
        d = cells.setdefault((h, nm), {})
        d[r["region"]] = d.get(r["region"], 0) + r["n"]
        reg_tot[r["region"]] = reg_tot.get(r["region"], 0) + r["n"]
    named_m = {h for (h, nm) in cells if nm}

    mat_channels = []
    for (h, nm), d in sorted(cells.items(),
                             key=lambda kv: -sum(kv[1].values()))[:15]:
        if nm:
            label = nm
        elif h in named_m:
            label = f"0x{h:02x} (gemischt)"
        else:
            label = f"0x{h:02x}"
        c = {"key": f"{h:02x}|{nm or ''}", "hash": h, "name": nm,
             "label": label, "resolved": bool(nm), "cells": d,
             "tot": sum(d.values())}
        # Pfad-Analyse pro Matrix-Kanal (Whitelist-Frage geprüft: das sind
        # Aggregat-Metadaten über Pfad-Strukturen — Repeater-Namen aus
        # offenen Adverts, Zählwerte, Ketten. Keine Inhalte, keine Absender,
        # keine Rohpakete; private Kanäle bleiben anonym (Zeile ohne Name).)
        # Benannte Zeilen: Delivery auf Name gefiltert; anonyme Zeilen:
        # hash-weit (wie im Live-Dashboard).
        if nm:
            where, args = "channel_hash = ? AND channel_mac_name = ?", [h, nm]
        else:
            where, args = "channel_hash = ?", [h]
        dl = path_delivery_stats(con, since, where=where, args=args,
                                 limit_repe=8, limit_origin=5, limit_chain=5)
        for e in dl["repeaters"] + dl["chains"]:
            if e.get("last"):
                e["last"] = datetime.fromtimestamp(
                    e["last"]).strftime("%d.%m. %H:%M")
        c["delivery"] = dl
        c["daily"] = channel_daily(con, where=where, args=args, days=14)
        mat_channels.append(c)

    data["matrix"] = {
        "regions": sorted(reg_tot, key=lambda r: -reg_tot[r]),
        "channels": mat_channels,
    }

    # Knoten (offene Advert-Infos) + Signal-Statistik
    agg = station_stats(con, since)
    nodes = []
    for r in con.execute(
            "SELECT * FROM nodes ORDER BY advert_count DESC, name LIMIT 100").fetchall():
        a = agg.get(r["hash3"], {})
        nodes.append({
            "name": r["name"], "type": r["node_type_name"],
            "lat": round(r["lat"], 5) if r["lat"] is not None else None,
            "lon": round(r["lon"], 5) if r["lon"] is not None else None,
            "adverts": r["advert_count"],
            "packets": a.get("n", 0),
            "snr_mean": round(a["snr_sum"] / a["snr_n"], 1) if a.get("snr_n") else None,
            "last_seen": datetime.fromtimestamp(
                a.get("last") or r["last_seen"] or 0).strftime("%d.%m. %H:%M"),
        })
    data["nodes"] = nodes

    # SNR-Histogramm (Paket-Level, anonym)
    labels, counts = snr_histogram(packet_snr_values(con, since))
    data["snr_hist"] = {"labels": labels, "counts": counts}

    # Top-Ursprünge (Repeater-Namen — offene Info aus Adverts/Pfaden;
    # über Hash-Varianten je Knoten zusammengeführt — origin_stats)
    data["origins"] = origin_stats(con, since, limit=10)
    con.close()
    return data


def sqlite_connect(db_path):
    import sqlite3
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    return con


# ---------------------------------------------------------------- render

def render(data: dict, out_dir: str | Path, site: dict | None = None) -> None:
    from jinja2 import Environment, FileSystemLoader  # lazy (Mac-Tests)
    env = Environment(loader=FileSystemLoader(str(TEMPLATE.parent)),
                      autoescape=True)
    # Das Template ist eine kleine JS-App: ALLES kommt aus dem eingebetteten
    # Datenobjekt (DATA) — Jinja macht hier bewusst fast nichts.
    # Ausnahme: site-Branding (Name/Observer/Region) aus config.yaml.
    html = env.get_template("export.html").render(data=data, site=site or {})
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "index.html").write_text(html, encoding="utf-8")
    (out / "data.json").write_text(
        json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    # Kompakt-Widget für die Einbettung auf Homepages (iframe) —
    # eigener, schlanker Aufbau ohne Navigation.
    (out / "widget.html").write_text(
        env.get_template("widget.html").render(data=data, site=site or {}),
        encoding="utf-8")


# ---------------------------------------------------------------- push

def export_enabled(cfg: dict) -> bool:
    """Kill-Schalter: `export.enabled: false` deaktiviert den öffentlichen
    Export KOMPLETT (kein Snapshot, kein Push). Default ohne Schlüssel:
    true — bestehende Configs (ohne das Feld) bleiben unverändert aktiv."""
    exp = cfg.get("export") or {}
    return bool(exp.get("enabled", True))


def push(cfg: dict, out_dir: str | Path) -> None:
    tgt = (cfg.get("export") or {}).get("target") or {}
    method = tgt.get("method", "none")
    if method == "none":
        log.info("Push übersprungen (export.target.method=none)")
        return
    host, user = tgt.get("host"), tgt.get("user")
    path, port = tgt.get("path", "/"), int(tgt.get("port", 22))
    if not (host and user):
        raise SystemExit("export.target: host/user fehlen — "
                         "Snapshot wird nur lokal erzeugt")
    files = sorted(Path(out_dir).glob("*"))
    if not files:
        raise SystemExit("Export-Ordner leer — nichts zu pushen")

    if method == "sftp":
        _push_sftp_paramiko(tgt, files, path, port)
        return
    elif method == "rsync":
        key = tgt.get("key") or None
        cmd = ["rsync", "-az", "--delete", f"{out_dir}/", f"{user}@{host}:{path}"]
        if key:
            cmd = ["rsync", "-e", f"ssh -i {key}", "-az", "--delete",
                   f"{out_dir}/", f"{user}@{host}:{path}"]
        log.info("Push per rsync nach %s@%s:%s", user, host, path)
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        if r.returncode != 0:
            raise SystemExit(f"rsync-Fehler: {r.stderr.strip()[-400:]}")
    else:
        raise SystemExit(f"unbekannte Push-Methode: {method}")
    log.info("Push OK")


# SFTP-Push via Paramiko (seit WP4, 12.12.2026). Ersetzt die frühere
# expect-Vorlage: keine pty-Passwort-Spiegelung mehr möglich, keine
# Prompt-Sync-Probleme (sshpass/expect waren gegen Ionos flaky), ein
# Datenweg statt drei. Die 3-Retry-Logik bleibt — die Ionos-Verbindung
# ist teils flaky. Paramiko wird lazy importiert, damit die stdlib-only-
# Tests (CI-Job „checks") ohne Third-Party-Pakete auskommen.


def _push_sftp_paramiko(tgt: dict, files: list[Path], path: str, port: int) -> None:
    host, user = tgt["host"], tgt["user"]
    base = path.rstrip("/")
    prefix = base + "/" if base else "/"

    # Ziel-Zugangsdaten prüfen, BEVOR paramiko gebraucht wird (Tests).
    key = tgt.get("key") or None
    password = None
    if not key:
        pw_file = tgt.get("password_file")
        if not pw_file:
            raise SystemExit("export.target: weder `key` noch "
                             "`password_file` gesetzt")
        pw_path = Path(pw_file).expanduser()
        if not pw_path.exists():
            raise SystemExit(f"password_file fehlt: {pw_path}")
        password = pw_path.read_text(encoding="utf-8").strip()

    try:
        import paramiko
    except ImportError:
        raise SystemExit("paramiko fehlt für export.target.method=sftp — "
                         "pip install paramiko (siehe requirements.txt)")
    logging.getLogger("paramiko").setLevel(logging.WARNING)  # Journal-Ruhe

    last_err = ""
    for attempt in range(1, 4):
        client = paramiko.SSHClient()
        client.load_system_host_keys()
        # Wie das frühere StrictHostKeyChecking=accept-new: unbekannte
        # Host-Schlüssel automatisch übernehmen (unattendierter Observer-
        # Push, kein interaktiver Login).
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            auth = ({"password": password, "allow_agent": False,
                     "look_for_keys": False} if password is not None
                    else {"key_filename": key})
            client.connect(host, port=port, username=user, timeout=30,
                           banner_timeout=30, auth_timeout=30, **auth)
            transport = client.get_transport()
            if transport:
                transport.set_keepalive(15)   # tote Verbindungen früh merken
            sftp = client.open_sftp()
            try:
                chan = sftp.get_channel()
                if chan is not None:
                    chan.settimeout(120)      # Hang-Schutz pro SFTP-Operation
                _ensure_remote_dir(sftp, path)
                for f in files:
                    sftp.put(str(f), prefix + f.name)
                # Verifikation wie das frühere ls: da UND gleiche Größe
                missing = [f.name for f in files
                           if not _remote_ok(sftp, prefix + f.name, f)]
                if not missing:
                    log.info("Push OK (%d Dateien, Versuch %d)",
                             len(files), attempt)
                    return
                last_err = f"unvollständig/falsche Größe: {missing}"
            finally:
                sftp.close()
        except paramiko.AuthenticationException as e:
            # Falsches Passwort/Key — Retries würden nichts ändern.
            raise SystemExit(f"SFTP-Authentifizierung fehlgeschlagen: {e}")
        except Exception as e:  # SSHException/socket/OSError — retry-würdig
            last_err = f"{type(e).__name__}: {e}"
        finally:
            client.close()
        log.warning("Push-Versuch %d/3 fehlgeschlagen (%s) — warte 20 s",
                    attempt, last_err)
        if attempt < 3:
            time.sleep(20)
    raise SystemExit(f"SFTP-Fehler nach 3 Versuchen: {last_err}")


def _ensure_remote_dir(sftp, path: str) -> None:
    """Zielordner componentweise anlegen, falls er fehlt (Chroot-Root '/'
    existiert immer; Unterordner-Pfade teils nicht)."""
    base = path.rstrip("/")
    if not base or base == "/":
        return
    absolute = base.startswith("/")
    acc = ""
    for part in (p for p in base.split("/") if p):
        acc = acc + "/" + part if (absolute or acc) else part
        try:
            sftp.stat(acc)
        except IOError:
            sftp.mkdir(acc)


def _remote_ok(sftp, remote_path: str, local: Path) -> bool:
    """Remote-Datei vorhanden und byte-gleich zur lokalen?"""
    try:
        return sftp.stat(remote_path).st_size == local.stat().st_size
    except IOError:
        return False


def main(argv=None):
    ap = argparse.ArgumentParser(description="Meshcore_Monitor Public-Export")
    ap.add_argument("--config", default="config.yaml")
    ap.add_argument("--hours", type=int, default=168)
    ap.add_argument("--push", action="store_true", help="Snapshot zum Ziel-Host pushen")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(name)s %(levelname)s %(message)s")
    cfg = load_config(args.config)
    if not export_enabled(cfg):
        log.info("Export deaktiviert (export.enabled: false) — nichts zu tun")
        return
    exp = cfg.get("export") or {}
    db_path = (cfg.get("database") or {}).get("path", "data/monitor.db")
    out_dir = exp.get("dir", "export")
    private_names = set(((cfg.get("channels") or {}).get("static") or {}).keys())
    data = collect(db_path, hours=args.hours, private_names=private_names)
    render(data, out_dir, cfg.get("site") or {})
    log.info("Export geschrieben: %s (index.html + data.json, %d Knoten, "
             "%d Kanäle)", out_dir, len(data["nodes"]), len(data["channels"]))
    if args.push:
        push(cfg, out_dir)


if __name__ == "__main__":
    main()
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
    nutzt OpenSSH sftp-Batch (Ionos-Webhosting) oder rsync (VPS).

Cron/Timer auf dem Pi: alle 15 min (siehe deploy/meshcore-monitor-export.*).
"""
from __future__ import annotations

import argparse
import json
import logging
import shutil
import subprocess
import tempfile
import time
from datetime import datetime
from pathlib import Path

from .analysis import (origin_stats, packet_snr_values, snr_histogram,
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
    exact = _exact_names(con, frozenset(private_names or ()))
    m3, m2, m1 = _node_name_map(con)

    def resolve(h):
        return m3.get(h) or m2.get(h) or m1.get((h or "")[:2]) or (h[:6] if h else None)

    def ch_label(h):
        if h in exact:
            return exact[h]
        return f"0x{h:02x}"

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

    data["channels"] = []
    for r in con.execute(
            """SELECT channel_hash, COUNT(*) n, COUNT(DISTINCT pkey_hash) msgs,
                      ROUND(AVG(hash_count),1) avg_hops, ROUND(AVG(snr),1) avg_snr
               FROM packets WHERE ts > ? AND valid=1 AND channel_hash IS NOT NULL
               GROUP BY channel_hash ORDER BY n DESC LIMIT 20""",
            (since,)).fetchall():
        d = dict(r)
        d["label"] = ch_label(r["channel_hash"])
        d["resolved"] = r["channel_hash"] in exact
        data["channels"].append(d)
    tot_ch = sum(c["n"] for c in data["channels"]) or 1
    for c in data["channels"]:
        c["pct"] = round(100 * c["n"] / tot_ch, 1)

    data["regions"] = [dict(r) for r in con.execute(
        """SELECT region, COUNT(*) n FROM packets
           WHERE ts > ? AND region != '' AND region IS NOT NULL
           GROUP BY region ORDER BY n DESC""", (since,)).fetchall()]

    data["hops"] = [dict(r) for r in con.execute(
        """SELECT COALESCE(hash_count,0) h, COUNT(*) n FROM packets
           WHERE ts > ? AND valid=1 GROUP BY h ORDER BY h""", (since,)).fetchall()]

    # Matrix Kanal×Region (Aggregate-Zählungen)
    mat: dict[int, dict[str, int]] = {}
    reg_tot: dict[str, int] = {}
    ch_tot: dict[int, int] = {}
    for r in con.execute(
            """SELECT channel_hash, region, COUNT(*) n FROM packets
               WHERE ts > ? AND valid=1 AND channel_hash IS NOT NULL
                 AND region != '' AND region IS NOT NULL
               GROUP BY channel_hash, region""", (since,)).fetchall():
        mat.setdefault(r["channel_hash"], {})[r["region"]] = r["n"]
        reg_tot[r["region"]] = reg_tot.get(r["region"], 0) + r["n"]
        ch_tot[r["channel_hash"]] = ch_tot.get(r["channel_hash"], 0) + r["n"]
    data["matrix"] = {
        "regions": sorted(reg_tot, key=lambda r: -reg_tot[r]),
        "channels": [{"hash": h, "label": ch_label(h), "resolved": h in exact,
                      "cells": mat[h], "tot": ch_tot[h]}
                     for h in sorted(ch_tot, key=lambda h: -ch_tot[h])[:15]],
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


# ---------------------------------------------------------------- push

def push(cfg: dict, out_dir: str | Path) -> None:
    tgt = (cfg.get("export") or {}).get("target") or {}
    method = tgt.get("method", "none")
    if method == "none":
        log.info("Push übersprungen (export.target.method=none)")
        return
    host, user = tgt.get("host"), tgt.get("user")
    path, port = tgt.get("path", "/"), int(tgt.get("port", 22))
    key = tgt.get("key") or None
    pw_file = tgt.get("password_file")
    if not (host and user):
        raise SystemExit("export.target: host/user fehlen — "
                         "Snapshot wird nur lokal erzeugt")
    files = sorted(Path(out_dir).glob("*"))
    if not files:
        raise SystemExit("Export-Ordner leer — nichts zu pushen")

    if method == "sftp":
        if pw_file:
            _push_sftp_expect(cfg, tgt, files, path, port)
            return
        # Key-Auth-Variante (kein Passwort)
        remote = " ".join(f"put {f} {path.rstrip('/')}/{f.name}" for f in files)
        batch = f"{remote}\nls -la {path}\n"
        with tempfile.NamedTemporaryFile("w", suffix=".sftp", delete=False) as fh:
            fh.write(batch)
            batch_file = fh.name
        cmd = ["sftp", "-P", str(port), "-b", batch_file]
        if key:
            cmd = ["sftp", "-i", key, "-P", str(port), "-b", batch_file]
        cmd.append(f"{user}@{host}")
        log.info("Push per SFTP (Key) nach %s@%s:%s", user, host, path)
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        Path(batch_file).unlink(missing_ok=True)
        if r.returncode != 0 or "denied" in (r.stderr + r.stdout).lower():
            raise SystemExit(f"SFTP-Fehler: {(r.stderr or r.stdout).strip()[-400:]}")
    elif method == "rsync":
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


# Expect-Tvorlage für Passwort-SFTP (sshpass hatte Prompt-Sync-Probleme
# gegen Ionos — expect ist hier verlässlich, beide Richtungen getestet).
# SICHERHEIT: log_user 0 ab Zeile 1 — sonst kann der pty das gesendete
# Passwort in die Ausgabe spiegeln (beobachtet 12.12.); Output wird erst für
# den Verifikations-ls wieder eingeschaltet (_expect_step(show=True)).
_EXPECT_SFTP = """\
log_user 0
set timeout 90
set fh [open $env(MESHMON_PW_FILE) r]
set pw [string trim [read $fh]]
close $fh
spawn sftp -P __PORT__ -o StrictHostKeyChecking=accept-new \
    -o PreferredAuthentications=password -o PubkeyAuthentication=no __USER__@__HOST__
expect {
  -re {(?i)(password|passcode)} { send -- "$pw\\r"; exp_continue }
  "sftp>" {}
  timeout { puts "EXPECT-TIMEOUT"; exit 2 }
  eof { puts "EXPECT-EOF"; exit 2 }
}
__COMMANDS__
send "quit\\r"
expect eof
"""


def _expect_step(cmd: str, show: bool = False) -> str:
    """Ein SFTP-Kommando + Prompt-Abwartung (robuster als Schuss-el-auseinander;
    Ionos brach rapid-fire-Sends teils die Verbindung). show=True schaltet
    die Expect-Ausgabe für diesen Schritt frei (nur für ls-Verifikation!)."""
    prefix = "log_user 1\n" if show else ""
    return (f'{prefix}send "{cmd}\\r"\n'
            'expect {\n'
            '  "sftp>" {}\n'
            '  timeout { puts "EXPECT-TIMEOUT"; exit 3 }\n'
            '  eof { puts "EXPECT-EOF-BEI-BEFEHL"; exit 3 }\n'
            '}\n')


def _push_sftp_expect(cfg, tgt, files, path: str, port: int) -> None:
    import os
    import time as _time
    pw_file = str(Path(tgt["password_file"]).expanduser())
    if not Path(pw_file).exists():
        raise SystemExit(f"password_file fehlt: {pw_file}")
    base = path.rstrip("/")
    prefix = base + "/" if base else "/"
    cmds = "".join(_expect_step(f"put {f} {prefix}{f.name}") for f in files)
    cmds += _expect_step(f"ls -la {path}", show=True)
    script = (_EXPECT_SFTP
              .replace("__PORT__", str(port))
              .replace("__HOST__", str(tgt["host"]))
              .replace("__USER__", str(tgt["user"]))
              .replace("__PATH__", path)
              .replace("__COMMANDS__", cmds))
    with tempfile.NamedTemporaryFile("w", suffix=".exp", delete=False) as fh:
        fh.write(script)
        script_path = fh.name
    os.chmod(script_path, 0o600)
    env = dict(os.environ, MESHMON_PW_FILE=pw_file)
    log.info("Push per SFTP (expect) nach %s@%s:%s", tgt["user"], tgt["host"], path)

    last_err = ""
    try:
        for attempt in range(1, 4):   # Ionos-Verbindung ist teils flaky → Retry
            try:
                r = subprocess.run(["expect", script_path], env=env,
                                   capture_output=True, text=True, timeout=300)
            except subprocess.TimeoutExpired:
                last_err = "Timeout (300 s)"
            else:
                out = (r.stdout or "") + (r.stderr or "")
                if r.returncode == 0 and "denied" not in out.lower():
                    missing = [f.name for f in files if f.name not in out]
                    if not missing:
                        log.info("Push OK (%d Dateien, Versuch %d)",
                                 len(files), attempt)
                        return
                    last_err = f"unvollständig, fehlen: {missing}"
                else:
                    last_err = f"rc={r.returncode}: {out.strip()[-200:]}"
            log.warning("Push-Versuch %d/3 fehlgeschlagen (%s) — warte 20 s",
                        attempt, last_err)
            if attempt < 3:
                _time.sleep(20)
    finally:
        Path(script_path).unlink(missing_ok=True)
    raise SystemExit(f"SFTP-Fehler nach 3 Versuchen: {last_err}")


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
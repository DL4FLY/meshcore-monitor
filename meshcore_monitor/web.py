"""Web-UI für Meshcore_Monitor (FastAPI + Jinja2 + Chart.js/CDN).

Leichtgewichtig: eine App, liest nur aus der SQLite (WAL → parallele
Schreib-Leser mit dem Ingest kein Problem), keine eigenen Background-Tasks.

Start (auf dem Pi, via systemd):
    uvicorn meshcore_monitor.web:app --host 0.0.0.0 --port 8081
"""
from __future__ import annotations

import json
import os
import time
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from . import channels as ch_mod
from .advert import NODE_TYPE_NAMES
from .analysis import (node_variant_maps, origin_stats,
                       packet_snr_values as pk_values, path_delivery_stats,
                       path_label, snr_histogram as _snr_histogram,
                       station_stats as _station_stats)
from .db import MonitorDB
from .ingest import Ingest, load_config

CONFIG_PATH = Path(os.environ.get("MESHMON_CONFIG", "config.yaml"))
TEMPLATES_DIR = Path(__file__).parent / "templates"

app = FastAPI(title="Meshcore_Monitor", docs_url=None, redoc_url=None)
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

_state: dict = {}


def _init() -> dict:
    """Lazy-Initialisierung (beim ersten Request); Config + DB + Kanalnamen."""
    if _state:
        return _state
    cfg = load_config(CONFIG_PATH)
    db = MonitorDB((cfg.get("database") or {}).get("path", "data/monitor.db"))

    known = list(((cfg.get("channels") or {}).get("known")) or [])
    static = Ingest._parse_static_keys((cfg.get("channels") or {}).get("static"))
    pub = (cfg.get("channels") or {}).get("public_key16")
    pub_key = None
    if pub:
        try:
            pub_key = bytes.fromhex(str(pub))
        except ValueError:
            pass
    cands = ch_mod.build_key_candidates(known, pub_key, static)
    hash_names = {h: [n for n, _ in c] for h, c in cands.items()}

    catalog: dict[int, list[tuple[str, str]]] = {}
    cat_path = (cfg.get("features") or {}).get("catalog_path")
    if cat_path and Path(cat_path).exists():
        try:
            catalog = ch_mod.load_catalog(cat_path)
        except (OSError, ValueError):
            pass

    _state.update(cfg=cfg, db=db, hash_names=hash_names, catalog=catalog)
    # Site-Branding für alle Templates (base.html-Footer etc.)
    templates.env.globals["site"] = cfg.get("site") or {}
    return _state


def _db() -> MonitorDB:
    return _init()["db"]


def _fmt_ts(ts) -> str:
    if not ts:
        return "–"
    return datetime.fromtimestamp(ts).strftime("%d.%m. %H:%M:%S")


def _node_names() -> dict[str, str]:
    """hash2/hash3 -> Knotenname (für Pfad-Auflösung)."""
    rows = _db().con.execute(
        "SELECT hash2, hash3, name FROM nodes WHERE name IS NOT NULL").fetchall()
    out: dict[str, str] = {}
    for r in rows:
        if r["hash3"]:
            out[r["hash3"]] = r["name"]
        if r["hash2"]:
            out.setdefault(r["hash2"], r["name"])
    return out


def _resolve(hash_hex: str | None, names: dict[str, str]) -> str:
    if not hash_hex:
        return "–"
    h = hash_hex.lower()
    return names.get(h, h[:6])


def _exact_channel_names(con) -> dict[int, str]:
    """Dominanter MAC-aufgelöster Kanalname je Hash-Byte (7-Tage-Fenster)."""
    out: dict[int, str] = {}
    rows = con.execute(
        """SELECT channel_hash, channel_mac_name, COUNT(*) n
           FROM packets WHERE channel_mac_name IS NOT NULL AND ts > ?
           GROUP BY channel_hash, channel_mac_name ORDER BY channel_hash, n DESC""",
        (time.time() - 7 * 86400,)).fetchall()
    for r in rows:
        out.setdefault(r["channel_hash"], r["channel_mac_name"])
    return out


def _channel_label(chash: int | None) -> str:
    if chash is None:
        return "–"
    st = _init()
    names = st["hash_names"].get(chash)
    if names:
        return " / ".join(names) + (" ⚠" if len(names) > 1 else "")
    cands = st["catalog"].get(chash) or []
    if cands:
        top = ", ".join(n for n, _ in cands[:3])
        return f"?0x{chash:02x} ({top}, +{max(len(cands) - 3, 0)})"
    return f"?0x{chash:02x}"


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request):
    st = _init()
    db, con = st["db"], st["db"].con
    now = time.time()
    day_ago = now - 86400

    totals = con.execute(
        "SELECT COUNT(*) n, SUM(COALESCE(snr,0)) s FROM packets WHERE ts > ?",
        (day_ago,)).fetchone()
    nodes_n = con.execute("SELECT COUNT(*) n FROM nodes").fetchone()["n"]
    msgs_24h = con.execute(
        "SELECT COUNT(*) n FROM messages WHERE last_ts > ?", (day_ago,)).fetchone()["n"]
    last_status = con.execute(
        """SELECT * FROM status
           WHERE noise_floor IS NULL OR noise_floor < -80
           ORDER BY id DESC LIMIT 1""").fetchone()

    # Stündlicher Traffic (letzte 48 h) für Chart.js
    hourly = con.execute(
        """SELECT strftime('%d.%m. %H:00', ts, 'unixepoch', 'localtime') h,
                  COUNT(*) n
           FROM packets WHERE ts > ? GROUP BY h ORDER BY MIN(ts)""",
        (now - 2 * 86400,)).fetchall()

    # Kanal-Tabelle: Aggregat über messages (dedupliziert) + Rohpakete
    channel_rows = con.execute(
        """SELECT channel_hash,
                  COUNT(*) packets,
                  SUM(copies) copies,
                  COUNT(DISTINCT pkey_hash) msgs,
                  MIN(hops_min) hops_min, MAX(hops_max) hops_max,
                  MAX(last_ts) last_ts
           FROM messages GROUP BY channel_hash ORDER BY msgs DESC LIMIT 30"""
    ).fetchall()

    # Regionen aus Paketen (24 h)
    region_rows = con.execute(
        """SELECT region, COUNT(*) n, MAX(ts) last_ts FROM packets
           WHERE region != '' AND region IS NOT NULL AND ts > ?
           GROUP BY region ORDER BY n DESC""", (day_ago,)).fetchall()

    # Herkunfts-Repeater (path roots) — über Hash-Varianten zusammengeführt
    origins = origin_stats(con, day_ago, limit=12)

    # Unbekannte Kanal-Hashes (Kandidaten aus Katalog schon im Label)
    exact_names = _exact_channel_names(con)
    unknown = [r["channel_hash"] for r in channel_rows
               if r["channel_hash"] not in st["hash_names"] and r["channel_hash"] is not None]

    return templates.TemplateResponse(request, "dashboard.html", {
        "packets_24h": totals["n"] or 0,
        "nodes_n": nodes_n,
        "msgs_24h": msgs_24h,
        "last_status": last_status,
        "hourly_labels": [r["h"] for r in hourly],
        "hourly_data": [r["n"] for r in hourly],
        "channels": [dict(r, label=(exact_names[r["channel_hash"]] + " ✓"
                                    if r["channel_hash"] in exact_names
                                    else _channel_label(r["channel_hash"])))
                     for r in channel_rows],
        "regions": region_rows,
        "origins": origins,
        "unknown_count": len(unknown),
        "fmt_ts": _fmt_ts,
    })


def _parse_chash(v: str | None) -> int | None:
    """Kanal-Hash-Filter: Dezimal ('90') oder Hex ('5a', '0x5a')."""
    if not v:
        return None
    v = v.strip()
    try:
        return int(v, 16) if not v.isdigit() else int(v, 10)
    except ValueError:
        return None


def _hash_resolvers(con):
    """(m3, m2, m1, fn): Hash-onderkarte -> Knotenname, mit 1-Byte-Fallback."""
    rows = con.execute(
        "SELECT hash1, hash2, hash3, name FROM nodes WHERE name IS NOT NULL"
    ).fetchall()
    m3 = {r["hash3"]: r["name"] for r in rows}
    m2: dict[str, str] = {}
    m1: dict[str, str] = {}
    for r in rows:
        if r["hash2"]:
            m2.setdefault(r["hash2"], r["name"])
        if r["hash1"] is not None:
            m1.setdefault(f"{r['hash1']:02x}", r["name"])

    def resolve(h: str) -> str:
        return m3.get(h) or m2.get(h) or m1.get(h[:2]) or (h[:6] if h else "–")

    return resolve


@app.get("/packets", response_class=HTMLResponse)
def packets(request: Request, hours: int = 24, ptype: int | None = None,
            chash: str | None = None, limit: int = 200):
    chash_val = _parse_chash(chash)
    con = _db().con
    q = """SELECT p.ts, p.valid, p.type_name, p.route, p.hash_count, p.hash_size,
                  p.tc1, p.channel_hash, p.channel_names, p.channel_mac_name,
                  p.region, p.snr, p.rssi, p.upstream, p.path, p.pkey_hash,
                  p.decode_error
           FROM packets p WHERE p.ts > ?"""
    args: list = [time.time() - hours * 3600]
    if ptype is not None:
        q += " AND p.ptype = ?"
        args.append(ptype)
    if chash_val is not None:
        q += " AND p.channel_hash = ?"
        args.append(chash_val)
    q += " ORDER BY p.ts DESC LIMIT ?"
    args.append(min(limit, 500))
    rows = con.execute(q, args).fetchall()
    resolve = _hash_resolvers(con)

    def chan_label(row) -> str:
        if row["channel_mac_name"]:
            return row["channel_mac_name"] + " ✓"
        if row["channel_hash"] is None:
            return "–"
        try:
            kn = json.loads(row["channel_names"] or "[]")
        except (TypeError, ValueError):
            kn = []
        if kn:
            return " / ".join(kn) + (" ⚠" if len(kn) > 1 else "")
        return _channel_label(row["channel_hash"])

    def path_list(row):
        """Pfad-Hashes als NAMES-Liste (Packet-Encode: 1/2/3 Byte je Hash)."""
        try:
            hashes = json.loads(row["path"] or "[]")
        except (TypeError, ValueError):
            return []
        return [resolve(h) for h in hashes]

    names_map = _node_names()
    out_rows = []
    for r in rows:
        d = dict(r)
        d["chan"] = chan_label(r)
        d["upstream_name"] = _resolve(r["upstream"], names_map)
        d["path_names"] = path_list(r)
        out_rows.append(d)

    return templates.TemplateResponse(request, "packets.html", {
        "rows": out_rows,
        "hours": hours, "ptype": ptype, "chash": chash or "",
        "fmt_ts": _fmt_ts,
    })


@app.get("/stats", response_class=HTMLResponse)
def stats(request: Request, hours: int = 24):
    """Auswertung: Paketarten, Kanäle (MAC-aufgelöst), Hops, Regionen."""
    con = _db().con
    since = time.time() - hours * 3600
    names = _node_names()
    exact = _exact_channel_names(con)

    # Paketarten
    types = con.execute(
        """SELECT type_name, COUNT(*) n, ROUND(AVG(hash_count),1) avg_hops,
                  MIN(hash_count) min_hops, MAX(hash_count) max_hops
           FROM packets WHERE ts > ? AND valid=1
           GROUP BY type_name ORDER BY n DESC""", (since,)).fetchall()
    total = sum(r["n"] for r in types) or 1

    # Hops-Verteilung
    hops = con.execute(
        """SELECT COALESCE(hash_count, 0) h, COUNT(*) n FROM packets
           WHERE ts > ? AND valid=1 GROUP BY h ORDER BY h""", (since,)).fetchall()

    # Kanal-Aggregat (exakte Namen, wo MAC-aufgelöst)
    ch_rows = con.execute(
        """SELECT channel_hash, COUNT(*) n, COUNT(DISTINCT pkey_hash) msgs,
                  ROUND(AVG(hash_count),1) avg_hops, MAX(hash_count) max_hops,
                  ROUND(AVG(snr),1) avg_snr, MAX(ts) last_ts
           FROM packets WHERE ts > ? AND valid=1 AND channel_hash IS NOT NULL
           GROUP BY channel_hash ORDER BY n DESC LIMIT 25""", (since,)).fetchall()

    def ch_label(h: int) -> str:
        if h in exact:
            return exact[h] + " ✓"
        return _channel_label(h)

    # Top-Kombinationen Kanal × Paketart
    combos = con.execute(
        """SELECT channel_hash, type_name, COUNT(*) n
           FROM packets WHERE ts > ? AND valid=1 AND channel_hash IS NOT NULL
           GROUP BY channel_hash, type_name ORDER BY n DESC LIMIT 15""",
        (since,)).fetchall()

    # Regionen
    regs = con.execute(
        """SELECT region, COUNT(*) n FROM packets
           WHERE ts > ? AND region != '' AND region IS NOT NULL
           GROUP BY region ORDER BY n DESC""", (since,)).fetchall()

    # Herkunfts-Repeater je Kanal (wichtigster Ursprung)
    origin_rows = con.execute(
        """SELECT p.channel_hash, p.upstream, COUNT(*) n
           FROM packets p WHERE p.ts > ? AND p.valid=1
             AND p.channel_hash IS NOT NULL AND p.upstream IS NOT NULL
           GROUP BY p.channel_hash, p.upstream
           ORDER BY p.channel_hash, n DESC""", (since,)).fetchall()
    top_origin: dict[int, str] = {}
    for r in origin_rows:
        top_origin.setdefault(r["channel_hash"],
                              _resolve(r["upstream"], names))

    return templates.TemplateResponse(request, "stats.html", {
        "hours": hours,
        "types": [dict(r, pct=round(100 * r["n"] / total, 1)) for r in types],
        "hops_labels": [str(r["h"]) for r in hops],
        "hops_data": [r["n"] for r in hops],
        "channels": [dict(r, label=ch_label(r["channel_hash"]),
                          origin=top_origin.get(r["channel_hash"], "–"))
                     for r in ch_rows],
        "combos": [dict(r, label=ch_label(r["channel_hash"])) for r in combos],
        "regions": regs,
        "fmt_ts": _fmt_ts,
    })


@app.get("/matrix", response_class=HTMLResponse)
def matrix(request: Request, hours: int = 24, ch: str | None = None,
           region: str | None = None):
    """Kanal×Region-Kreuzanalyse mit Drill-down:
       ohne Filter  = Matrix (Kanal zeile, Region spalte)
       ch=xx        = Kanal-Detail: welche Regionen, Hops, Ursprünge
       region=name  = Region-Detail: welche Kanäle, Hops, Ursprünge
    """
    con = _db().con
    since = time.time() - hours * 3600
    names_map = _node_names()
    exact = _exact_channel_names(con)

    def ch_label(h: int) -> str:
        return exact[h] + " ✓" if h in exact else _channel_label(h)

    # ---------- Detail-Modus ----------
    if ch is not None or region:
        if ch is not None:
            ch_h = _parse_chash(ch)
            if ch_h is None:
                return RedirectResponse("/matrix", status_code=303)
            where = "channel_hash = ?"
            args = [ch_h]
            title = ch_label(ch_h)
            group_field, mode = "region", "channel"     # Kanal → Regionen
        else:
            where = "region = ?"
            args = [region or ""]
            title = f"#{region}"
            group_field, mode = "channel_hash", "region"  # Region → Kanäle

        groups = con.execute(
            f"""SELECT {group_field} k, COUNT(*) n,
                       COUNT(DISTINCT pkey_hash) msgs,
                       ROUND(AVG(hash_count),1) avg_hops,
                       MAX(hash_count) max_hops,
                       ROUND(AVG(snr),1) avg_snr, MAX(ts) last_ts
                FROM packets
                WHERE valid=1 AND ts > ? AND {where}
                  AND {group_field} IS NOT NULL
                  AND ({group_field} != '' OR typeof({group_field})='integer')
                GROUP BY {group_field} ORDER BY n DESC""",
            [since] + args).fetchall()

        group_rows = []
        tot = sum(r["n"] for r in groups) or 1
        for r in groups:
            d = dict(r)
            d["pct"] = round(100 * r["n"] / tot, 1)
            if group_field == "region":
                d["label"] = f"#{r['k']}"
                d["href"] = f"/matrix?hours={hours}&region={r['k']}"
            else:
                d["label"] = ch_label(r["k"])
                d["href"] = f"/matrix?hours={hours}&ch={r['k']:02x}"
            group_rows.append(d)

        hops = con.execute(
            f"""SELECT COALESCE(hash_count,0) h, COUNT(*) n FROM packets
                WHERE valid=1 AND ts > ? AND {where}
                GROUP BY h ORDER BY h""", [since] + args).fetchall()
        # Pfad-Analyse: Herkunft (path[0]) + alle leitenden Repeater +
        # häufigste Ketten (für Kanal- UND Region-Drill-down identisch)
        delivery = path_delivery_stats(con, since, where=where, args=args)
        maps = node_variant_maps(con)
        stats = con.execute(
            f"""SELECT COUNT(*) n, COUNT(DISTINCT pkey_hash) msgs,
                       ROUND(AVG(snr),1) snr, ROUND(AVG(hash_count),1) hops
                FROM packets WHERE valid=1 AND ts > ? AND {where}""",
            [since] + args).fetchone()
        samples = con.execute(
            f"""SELECT ts, type_name, region, channel_hash, hash_count, snr,
                       rssi, upstream, path FROM packets
                WHERE valid=1 AND ts > ? AND {where}
                ORDER BY ts DESC LIMIT 15""", [since] + args).fetchall()

        return templates.TemplateResponse(request, "matrix.html", {
            "hours": hours, "mode": mode, "title": title,
            "stats": stats, "group_rows": group_rows,
            "group_header": "Regionen darauf" if mode == "channel"
                            else "Kanäle darin",
            "hops_labels": [str(r["h"]) for r in hops],
            "hops_data": [r["n"] for r in hops],
            "delivery": delivery,
            "samples": [dict(r, upstream_name=_resolve(r["upstream"], names_map),
                             path_lbl=path_label(r["path"], maps),
                             chan=ch_label(r["channel_hash"])
                             if r["channel_hash"] is not None else "–")
                        for r in samples],
            "fmt_ts": _fmt_ts,
        })

    # ---------- Matrix-Modus ----------
    rows = con.execute(
        """SELECT channel_hash, region, COUNT(*) n FROM packets
           WHERE valid=1 AND ts > ? AND channel_hash IS NOT NULL
             AND region != '' AND region IS NOT NULL
           GROUP BY channel_hash, region ORDER BY n DESC""",
        (since,)).fetchall()
    ch_tot: dict[int, int] = {}
    reg_tot: dict[str, int] = {}
    cell: dict[tuple[int, str], int] = {}
    for r in rows:
        h, reg, n = r["channel_hash"], r["region"], r["n"]
        ch_tot[h] = ch_tot.get(h, 0) + n
        reg_tot[reg] = reg_tot.get(reg, 0) + n
        cell[(h, reg)] = n
    ch_order = sorted(ch_tot, key=lambda h: -ch_tot[h])[:15]
    reg_order = sorted(reg_tot, key=lambda r: -reg_tot[r])

    return templates.TemplateResponse(request, "matrix.html", {
        "hours": hours, "mode": "matrix",
        "ch_order": [{"h": h, "label": ch_label(h), "tot": ch_tot[h],
                      "href": f"/matrix?hours={hours}&ch={h:02x}"}
                     for h in ch_order],
        "reg_order": [{"reg": r, "tot": reg_tot[r],
                       "href": f"/matrix?hours={hours}&region={r}"}
                      for r in reg_order],
        "cells": {f"{h}|{reg}": n for (h, reg), n in cell.items()},
    })


@app.get("/nodes", response_class=HTMLResponse)
def nodes(request: Request, hours: int = 168, minpk: int = 5,
          ntype: str | None = None):
    con = _db().con
    since = time.time() - hours * 3600
    agg = _station_stats(con, since)

    # Typ-Filter (Formular liefert "" bei „Alle")
    type_filter = None
    if ntype not in (None, ""):
        try:
            type_filter = int(ntype)
        except ValueError:
            type_filter = None

    rows = []
    for r in con.execute("SELECT * FROM nodes").fetchall():
        if type_filter is not None and r["node_type"] != type_filter:
            continue
        a = agg.get(r["hash3"], {})
        snr_mean = a["snr_sum"] / a["snr_n"] if a.get("snr_n") else None
        adv_mean = (a["adv_snr_sum"] / a["adv_snr_n"]
                    if a.get("adv_snr_n") else None)
        rssi_mean = a["rssi_sum"] / a["rssi_n"] if a.get("rssi_n") else None
        rows.append(dict(r,
                         n=a.get("n", 0),
                         weak=a.get("n", 0) < minpk,
                         snr_mean=snr_mean, snr_min=a.get("snr_min"),
                         snr_max=a.get("snr_max"), rssi_mean=rssi_mean,
                         adv=a.get("adverts", 0), adv_snr_mean=adv_mean,
                         adv_snr_best=a.get("adv_snr_best"),
                         adv_snr_worst=a.get("adv_snr_worst"),
                         last=a.get("last") or r["last_seen"]))

    # Histogramm = SNR aller Einzel-Pakete (die „Verbindungs-dB“)
    hist_labels, hist_data = _snr_histogram(pk_values(con, since))

    def strength_key(s):
        # Stärke-Sortierung: SNR Ø aller Pakete, dann Advert-SNR Ø, dann Count
        return (-(s["snr_mean"] if s["snr_mean"] is not None
                  else s["adv_snr_mean"] if s["adv_snr_mean"] is not None
                  else -99.0), -s["n"])

    rows.sort(key=strength_key)

    # Balkendiagramm: SNR Ø der stationen mit genug Datenpunkten
    chart = [s for s in rows if s["snr_mean"] is not None
             and s["n"] >= max(3, minpk)]
    chart = sorted(chart, key=lambda s: s["snr_mean"], reverse=True)[:20]

    return templates.TemplateResponse(request, "nodes.html", {
        "rows": rows, "hours": hours, "minpk": minpk, "fmt_ts": _fmt_ts,
        "ntype": ntype or "", "type_options": sorted(NODE_TYPE_NAMES.items()),
        "hist_labels": hist_labels, "hist_data": hist_data,
        "chart_labels": [(s["name"] or s["hash3"]) for s in chart],
        "chart_data": [round(s["snr_mean"], 1) for s in chart],
    })


@app.get("/changes", response_class=HTMLResponse)
def changes_view(request: Request):
    rows = _db().list_changes(limit=200)
    return templates.TemplateResponse(request, "changes.html", {
        "rows": rows, "fmt_ts": _fmt_ts,
    })


@app.post("/changes")
def add_change(target: str = Form(""), note: str = Form(...),
               author: str = Form("")):
    _db().add_change(target.strip(), note.strip(), author=author.strip())
    return RedirectResponse("/changes", status_code=303)
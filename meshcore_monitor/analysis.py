"""Gemeinsame Auswertungs-Bausteine für Web-UI und statischen Export.

Bewusst ohne Web-Dependencies (nur sqlite3/stdlib), damit der Export
auch ohne FastAPI/Jinja2-Laufzeitumgebung nutzbar ist.
"""
from __future__ import annotations

import json


def station_stats(con, since: float) -> dict:
    """Signal-Statistik je Knoten über alle Pakete seit `since`.

    Ein Paket zählt für jede Station, deren Hash im Pfad steht (sie hat es
    weitergeleitet/gehört) plus das eigene Advert. SNR/RSSI = Empfangsqualität
    beim Observer — über mehrere Hops stapeln sich Dämpfungen, deshalb ist das
    SNR des direkten Adverts der beste Indikator für die echte Nachbarschaft.
    """
    rows = con.execute("SELECT * FROM nodes").fetchall()
    by3 = {r["hash3"]: r["hash3"] for r in rows}
    by2 = {r["hash2"]: r["hash3"] for r in rows if r["hash2"]}
    by1 = {int(r["hash1"]): r["hash3"] for r in rows if r["hash1"] is not None}

    def new_agg():
        return {"n": 0, "snr_n": 0, "snr_sum": 0.0, "snr_min": None,
                "snr_max": None, "rssi_n": 0, "rssi_sum": 0.0, "last": 0.0,
                "adverts": 0, "adv_snr_n": 0, "adv_snr_sum": 0.0,
                "adv_snr_best": None, "adv_snr_worst": None}

    agg: dict[str, dict] = {}
    pk = con.execute(
        """SELECT ts, ptype, path, advert_pubkey, snr, rssi
           FROM packets WHERE valid=1 AND ts > ?""", (since,)).fetchall()
    for r in pk:
        try:
            path = json.loads(r["path"] or "[]")
        except (TypeError, ValueError):
            path = []
        targets = set()
        for h in path:
            if len(h) == 6 and h in by3:
                targets.add(by3[h])
            elif len(h) == 4 and h in by2:
                targets.add(by2[h])
            elif len(h) == 2:
                k = by1.get(int(h, 16))
                if k:
                    targets.add(k)

        owner = None
        if r["ptype"] == 4 and r["advert_pubkey"]:
            owner = by3.get(r["advert_pubkey"][:6])
            targets.add(owner)

        for k in targets:
            a = agg.setdefault(k, new_agg())
            a["n"] += 1
            if r["ts"]:
                a["last"] = max(a["last"], r["ts"])
            if r["snr"] is not None:
                a["snr_n"] += 1
                a["snr_sum"] += r["snr"]
                a["snr_min"] = r["snr"] if a["snr_min"] is None else min(a["snr_min"], r["snr"])
                a["snr_max"] = r["snr"] if a["snr_max"] is None else max(a["snr_max"], r["snr"])
            if r["rssi"] is not None:
                a["rssi_n"] += 1
                a["rssi_sum"] += r["rssi"]

        if owner:
            a = agg.setdefault(owner, new_agg())
            a["adverts"] += 1
            if r["snr"] is not None:
                a["adv_snr_n"] += 1
                a["adv_snr_sum"] += r["snr"]
                a["adv_snr_best"] = (r["snr"] if a["adv_snr_best"] is None
                                     else max(a["adv_snr_best"], r["snr"]))
                a["adv_snr_worst"] = (r["snr"] if a["adv_snr_worst"] is None
                                      else min(a["adv_snr_worst"], r["snr"]))
    return agg


def snr_histogram(snr_values) -> tuple[list[str], list[int]]:
    """SNR-Verteilung in 3-dB-Buckets (-24 … +24 dB)."""
    labels = [f"{b}…{b + 3}" for b in range(-24, 24, 3)] + ["≥24"]
    counts = [0] * len(labels)
    for s in snr_values:
        if s is None:
            continue
        idx = int((s + 24) // 3)
        counts[max(0, min(len(labels) - 1, idx))] += 1
    return labels, counts


def packet_snr_values(con, since: float) -> list[float]:
    """Alle SNR-Werte der Pakete seit `since` (für Histogramm)."""
    return [r[0] for r in con.execute(
        "SELECT snr FROM packets WHERE valid=1 AND snr IS NOT NULL AND ts > ?",
        (since,))]


def origin_stats(con, since: float, limit: int = 10,
                 where: str | None = None, args=None) -> list[dict]:
    """Paket-Zählung je Ursprungs-Repeater (path[-1]/upstream).

    Wichtig: Der gleiche Repeater erscheint je nach Pfad-Kodierung als
    1-, 2- oder 3-Byte-Hash („a7be28" / „a7be" / „a7") — ein naïves
    GROUP BY upstream führt deshalb DUPLIKTE mit unterschiedlichen Zahlen
    herbei. Diese Funktion löst jeden Hash über die Knotentabelle auf
    (hash3 → hash2 → eindeutiges hash1) und fasst die Zählungen je
    physikalischen Knoten zusammen. Unaufgelöste Hashes bleiben einzeln.
    """
    q = """SELECT upstream, COUNT(*) n FROM packets
           WHERE valid=1 AND ts > ? AND upstream IS NOT NULL"""
    params: list = [since]
    if where:
        q += f" AND {where}"
        params += list(args or [])
    q += " GROUP BY upstream ORDER BY n DESC LIMIT 300"
    rows = con.execute(q, params).fetchall()
    nodes = con.execute(
        "SELECT hash1, hash2, hash3, name FROM nodes").fetchall()
    m3 = {r["hash3"]: r for r in nodes}
    m2: dict[str, object] = {}
    m1: dict[str, list] = {}
    for r in nodes:
        if r["hash2"]:
            m2.setdefault(r["hash2"], r)
        if r["hash1"] is not None:
            m1.setdefault(f"{r['hash1']:02x}", []).append(r)

    merged: dict[str, dict] = {}
    for r in rows:
        h = (r["upstream"] or "").lower()
        node = None
        if len(h) == 6:
            node = m3.get(h)
        elif len(h) == 4:
            node = m2.get(h)
        elif len(h) == 2:
            cands = m1.get(h, [])
            if len(cands) == 1:      # 1 Byte ist mehrdeutig → nur bei exakt 1 Treffer
                node = cands[0]
        if node is not None:
            key = node["hash3"]
            name = node["name"] or key
        else:
            key = h
            name = h[:6]
        e = merged.setdefault(key, {"name": name, "hash": key, "n": 0})
        e["n"] += r["n"]
    return sorted(merged.values(), key=lambda x: -x["n"])[:limit]
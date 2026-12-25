"""Gemeinsame Auswertungs-Bausteine für Web-UI und statischen Export.

Bewusst ohne Web-Dependencies (nur sqlite3/stdlib), damit der Export
auch ohne FastAPI/Jinja2-Laufzeitumgebung nutzbar ist.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta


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
    maps = node_variant_maps(con)
    merged: dict[str, dict] = {}
    for r in rows:
        h = (r["upstream"] or "").lower()
        node = _resolve_hash(h, maps)
        if node is not None:
            key = node["hash3"]
            name = node["name"] or key
        else:
            key = h
            name = h[:6]
        e = merged.setdefault(key, {"name": name, "hash": key, "n": 0})
        e["n"] += r["n"]
    return sorted(merged.values(), key=lambda x: -x["n"])[:limit]


# ------------------------------------------------ Pfad-Analyse (Herkunft/Lieferung)

def node_variant_maps(con):
    """(m3, m2, m1) — Varianten-Maps für die Hash-Auflösung über die
    Knotentabelle.

    m3: 6-Zeichen-Hash → Knoten-Zeile; m2: 4-Zeichen → Zeile (erster
    gewinnt); m1: 2-Zeichen → Zeilen-LISTE (1 Byte kann mehrdeutig sein —
    mehrere Knoten teilen sich den Erstbyte)."""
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
    return m3, m2, m1


def _resolve_hash(h: str, maps):
    """Hash-String (2/4/6 Hex-Zeichen) → Knoten-Zeile oder None.

    1 Byte wird nur aufgelöst, wenn exakt EIN Knoten den Erstbyte trägt
    (sonst mehrdeutig → None, siehe Test test_ambiguous_single_byte)."""
    m3, m2, m1 = maps
    h = (h or "").lower()
    if len(h) == 6:
        return m3.get(h)
    if len(h) == 4:
        return m2.get(h)
    if len(h) == 2:
        cands = m1.get(h, [])
        if len(cands) == 1:
            return cands[0]
    return None


def _path_entry(h: str, maps) -> tuple[str, str, str, bool]:
    """Ein Pfad-Hash → (Schlüssel, Label, Anzeige-Hash, mehrdeutig?).

    Der Schlüssel ist der kanonische Aggregations-Schlüssel: aufgelöst →
    hash3 des Knotens; mehrdeutiger 1-Byte-Hash → '0xNN'; sonst der
    Roh-Hash (bleibt damit ehrlich einzeln statt willkürlich zugeordnet)."""
    h = (h or "").lower()
    node = _resolve_hash(h, maps)
    if node is not None:
        return (node["hash3"], node["name"] or node["hash3"],
                node["hash3"], False)
    if len(h) == 2 and len(maps[2].get(h, [])) > 1:
        return "0x" + h, f"0x{h}?", h, True
    return h, h[:6], h[:6], False


def channel_group_label(chash: int | None, name: str | None,
                        named_hashes: set, private=frozenset()) -> str:
    """Label einer Kanal-Gruppe (Hash-Byte, MAC-aufgelöster Name).

    Kollidierende Hashes werden pro Name getrennt ausgewiesen (Nutzer-
    Wunsch 12.12.): benannte Gruppen tragen ihren Namen; die Gruppe der
    Pakete ohne MAC-Treffer heißt „0xNN (gemischt)", wenn es auf demselben
    Hash benannte Geschwister gibt, sonst schlicht „0xNN". Private
    (statische) Namen werden nie sichtbar — ihre Pakete fallen in die
    anonyme Gruppe."""
    if name and name not in private:
        return name
    if chash is None:
        return "–"
    if chash in named_hashes:
        return f"0x{chash:02x} (gemischt)"
    return f"0x{chash:02x}"


def channel_stats(con, since: float, limit: int = 30) -> list[dict]:
    """Einheitliche Kanal-Aggregation für Web-UI, Export und Widget.

    Basis sind ausschließlich validierte Pakete im Zeitfenster (`ts > since`),
    gruppiert pro MAC-aufgelöstem Kanalnamen (Kollisions-Hashes bleiben
    getrennt). Sortierung nach Paketzahl absteigend mit deterministischem
    Tie-Break — damit nennen Dashboard, Auswertung, öffentliche Übersicht
    und Widget im selben Fenster denselben Spitzenreiter."""
    rows = con.execute(
        """SELECT channel_hash, channel_mac_name,
                  COUNT(*) n,
                  COUNT(DISTINCT pkey_hash) msgs,
                  MIN(hash_count) min_hops,
                  ROUND(AVG(hash_count),1) avg_hops,
                  MAX(hash_count) max_hops,
                  ROUND(AVG(snr),1) avg_snr,
                  MAX(ts) last_ts
           FROM packets
           WHERE ts > ? AND valid=1 AND channel_hash IS NOT NULL
           GROUP BY channel_hash, channel_mac_name
           ORDER BY n DESC, channel_hash ASC,
                    COALESCE(channel_mac_name, '') ASC
           LIMIT ?""", (since, limit)).fetchall()
    return [dict(r) for r in rows]


def channel_daily(con, where: str | None = None, args=None,
                  days: int = 14) -> dict:
    """Pakete pro Kalendertag für eine Kanal-/Regionsgruppe (lückenlos).

    Unabhängig vom Auswertungs-Zeitfenster der Seite: liefert die letzten
    `days` Tage inkl. Tagen ohne Verkehr (0), damit der Traffic-Trend
    (zu-/abnehmend) auf einen Blick sichtbar ist. Zusätzlich Vergleich
    letzte 7 Tage vs. vorherige 7 Tage."""
    now = datetime.now()
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    start = today - timedelta(days=days - 1)
    day_keys: list[str] = []
    labels: list[str] = []
    for i in range(days):
        d = start + timedelta(days=i)
        day_keys.append(d.strftime("%Y-%m-%d"))
        labels.append(d.strftime("%d.%m."))
    q = """SELECT strftime('%Y-%m-%d', ts, 'unixepoch', 'localtime') d,
                  COUNT(*) n
           FROM packets
           WHERE valid=1 AND ts >= ?"""
    params: list = [start.timestamp()]
    if where:
        q += f" AND {where}"
        params += list(args or [])
    q += " GROUP BY d"
    counts = {r["d"]: r["n"] for r in con.execute(q, params)}
    data = [int(counts.get(k, 0)) for k in day_keys]
    total = sum(data)
    out = {"labels": labels, "data": data, "days": days,
           "total": total,
           "avg": round(total / days, 1) if days else 0}
    if days >= 14:
        last7 = sum(data[-7:])
        prev7 = sum(data[-14:-7])
        out.update(last7=last7, prev7=prev7,
                   trend_pct=(round(100 * (last7 - prev7) / prev7, 1)
                              if prev7 else None))
    return out


def path_label(path, maps) -> str:
    """Pfad (JSON-String oder Liste) → 'Name A → Name B → …'.

    Ungültig/leer → leerer String. Unaufgelöste Hashes bleiben 0xNN bzw.
    0xNN? (mehrdeutig)."""
    if isinstance(path, str):
        try:
            path = json.loads(path or "[]")
        except ValueError:
            return ""
    return " → ".join(_path_entry(h, maps)[1] for h in (path or []))


def path_delivery_stats(con, since: float, where: str | None = None, args=None,
                        limit_repe: int = 15, limit_origin: int = 8,
                        limit_chain: int = 8,
                        row_cap: int = 50000) -> dict:
    """Herkunfts- & Lieferungs-Analyse aus den gespeicherten Pfaden.

    Richtung: path[0] = senderseitig erster Repeater, letztes Element =
    direkter Vorleiter zum Observer. Drei Aggregationen in einem Lauf
    (Fenster ab `since`, optional per `where`/`args` gefiltert — z. B.
    channel_hash = ? oder region = ?):

    * ``origins``   — path[0]: „Woher kommt das?"
    * ``repeaters`` — jede Position im Pfad (mit Hash-Varianten-Merge):
                      „Welche Repeater leiten das?" — ``direct`` = wie
                      oft war dieser Knoten der letzte Vorleiter?
    * ``chains``    — häufigste normalisierte Pfad-Ketten.

    Pakete ohne Pfad (DIREKT-Route) werden übersprungen, aber gezählt
    (``empty``). ``row_cap`` begrenzt den Scan (neueste zuerst); wird er
    erreicht, warnt ``capped: True``, dass die Zahlen unterschätzt sind."""
    cond = "valid=1 AND ts > ?"
    params: list = [since]
    if where:
        cond += f" AND {where}"
        params += list(args or [])
    total = con.execute(
        f"SELECT COUNT(*) n FROM packets WHERE {cond}", params).fetchone()["n"]
    rows = con.execute(
        f"SELECT ts, path FROM packets WHERE {cond} ORDER BY ts DESC LIMIT ?",
        params + [row_cap]).fetchall()

    maps = node_variant_maps(con)
    repeaters: dict[str, dict] = {}
    origins: dict[str, dict] = {}
    chains: dict[tuple, dict] = {}
    pathed = empty = 0

    for r in rows:
        try:
            path = json.loads(r["path"] or "[]")
        except (TypeError, ValueError):
            path = []
        if not path:
            empty += 1
            continue
        pathed += 1
        entries = [_path_entry(h, maps) for h in path]
        last_i = len(entries) - 1
        ts = r["ts"] or 0.0
        for i, (key, label, disp, amb) in enumerate(entries):
            e = repeaters.get(key)
            if e is None:
                e = repeaters[key] = {"name": label, "hash": disp, "n": 0,
                                      "direct": 0, "last": 0.0,
                                      "ambiguous": amb}
            e["n"] += 1
            e["last"] = max(e["last"], ts)
            if i == last_i:
                e["direct"] += 1
            if i == 0:
                o = origins.get(key)
                if o is None:
                    o = origins[key] = {"name": label, "hash": disp, "n": 0}
                o["n"] += 1
        ck = tuple(e[0] for e in entries)
        c = chains.get(ck)
        if c is None:
            c = chains[ck] = {"label": " → ".join(e[1] for e in entries),
                              "n": 0, "last": 0.0}
        c["n"] += 1
        c["last"] = max(c["last"], ts)

    denom = pathed or 1
    rep_out = sorted(repeaters.values(), key=lambda x: -x["n"])[:limit_repe]
    for e in rep_out:
        e["pct"] = round(100 * e["n"] / denom, 1)
    org_out = sorted(origins.values(), key=lambda x: -x["n"])[:limit_origin]
    for e in org_out:
        e["pct"] = round(100 * e["n"] / denom, 1)
    chain_out = sorted(chains.values(), key=lambda x: -x["n"])[:limit_chain]
    return {"total": total, "pathed": pathed, "empty": empty,
            "capped": len(rows) >= row_cap,
            "repeaters": rep_out, "origins": org_out, "chains": chain_out}
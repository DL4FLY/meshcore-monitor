# Konfiguration (`config.yaml`)

Zentrale Konfigurationsdatei des Observers: `config.yaml` im
Installationsverzeichnis (bei der Installation von `install.sh` erzeugt
oder manuell: `cp config.example.yaml config.yaml`).

**Grundregeln:**

- `config.yaml` wird **nie** committet (steht in `.gitignore`) — sie
  kann private Kanal-Keys enthalten.
- Dateirechte `600`, Eigentümer: der Service-User.
- Relative Pfade beziehen sich auf das Installationsverzeichnis.

Vollständige Referenz — alle Blöcke, alle Schlüssel, Defaults in Klammern.

## `mqtt` — Datenquelle (Open_Hop-Feed)

| Schlüssel | Default | Bedeutung |
|---|---|---|
| `host` | `127.0.0.1` | MQTT-Broker (lokaler Mosquitto der Installation) |
| `port` | `1883` | |
| `topics` | — | Abos im Format `meshcore/<IATA>/+/packets` und `…/status` — `<IATA>` = IATA-Code des Observers in Open_Hop, `+` = Platzhalter für den Observer-Public-Key |

## `database` — SQLite-Speicher

| Schlüssel | Default | Bedeutung |
|---|---|---|
| `path` | `data/monitor.db` | Detail-DB (Rohpakete, Messages, Knoten, Status, Änderungs-Log) — **bleibt lokal** |
| `retention_days` | `90` | wie lange Rohpakete vorgehalten werden; Nodes/Messages/Status/Changes bleiben dauerhaft erhalten |

## `channels` — Kanalnamen und -Keys

| Schlüssel | Bedeutung |
|---|---|
| `known` | Liste von Kanalnamen (Format `#hashtag`, kleingeschrieben, mit `#`). Der On-Air-Hash wird je Name abgeleitet: bei Hashtag-Kanälen `key16 = SHA256(name)[:16]`, `channel_hash = SHA256(key16)[0]` |
| `public_key16` | Optional: statischer Key des „Public"-Kanals (Firmware-Konstante, öffentlich bekannt) — nur setzen, wenn Public-Traffic ausgewertet werden soll |
| `static` | Private Kanäle: `"name": "<hex, 16 oder 32 Byte key>"`. **GEHEIMNIS — nur in der lokalen `config.yaml`, niemals committen!** |

**Kollisions-Fakt:** 1-Byte-Hashes kollidieren massenhaft (im Katalog
~12 Namen pro Byte). Die exakte Paket-Zuordnung erfolgt deshalb per
**MAC-Verifikation**: Eine Meldung bekommt einen Namen nur, wenn ihre
MAC zum abgeleiteten Key passt. Kanäle mit gleichem Hash-Byte werden so
sauber getrennt — und fremder Traffic auf einem geteilten Hash erhält
gar keinen Namen. In allen Übersichtstabellen (Dashboard, Auswertung,
Matrix, öffentlicher Snapshot) wird deshalb **pro Kanalname eine eigene
Zeile** geführt; Pakete ohne MAC-Treffer auf einem benannten Hash
erscheinen in einer eigenen `0xNN (gemischt)`-Zeile.

**Kanalnamen im Betrieb ergänzen:** Über die Dashboard-Seite **Kanäle**
(`/channels`) lassen sich zusätzliche Kanalnamen ohne Service-Neustart
hinzufügen oder entfernen. Gespeicherte Altdaten werden beim Ergänzen
sofort per MAC nachträglich aufgelöst; neue Pakete greifen die Namen
innerhalb von ~20 s auf. (Nur in der `config.yaml` gepflegte Namen
erfordern einen Neustart.)

**Dauerhafte Kuratierung:** Längerfristig gepflegte Kanalnamen gehören in
`channels.known` der `config.yaml` — diese Liste übersteht einen
DB-Reset und lässt sich auf mehreren Hosts (z. B. mehreren Observern)
identisch halten. Runtime-Einträge über `/channels` liegen ausschließlich
in der Datenbank und sind für temporäre Ergänzungen gedacht: bei einem
DB-Reset gehen sie verloren.

## `regions` — Transport-Code-Auflösung

| Schlüssel | Bedeutung |
|---|---|
| `names` | Bekannte Regions-Namen (z. B. `de`, `de-bw`, `de-bw-ka` — kleingeschrieben, case-sensitive). Der Regions-Code auf der Luft ist eine payload-abhängige HMAC-Größe; Auflösung = Neuberechnung + Vergleich (keine Rücktabelle möglich) |

## `features`

| Schlüssel | Default | Bedeutung |
|---|---|---|
| `catalog_path` | `seed/channels-unique.json` | Community-Kanal-Katalog (CC0): Hashtag-Namen dienen als zusätzliche **MAC-Kandidaten** (löst Kanäle aus Nachbarregionen wie `#rastatt` auf, ohne die kuratierte Liste zu vergrößern) und als Kandidaten-Anzeige für unbekannte Hash-Bytes, bis die MAC einen eindeutig auflöst |

## `web` — Dashboard

| Schlüssel | Default | Bedeutung |
|---|---|---|
| `host` | `0.0.0.0` | Bind-Adresse — Zugriff per Firewall/VPN/LAN einschränken! |
| `port` | `8081` | |

## `site` — Branding (optional)

| Schlüssel | Bedeutung |
|---|---|
| `name` | Anzeigename (z. B. Schule/Verein/Gruppe) |
| `observer` | Observer-Rufzeichen/-ID |
| `region` | Regions-Bezug |

Leer lassen → generische Anzeige „MeshCore Observer". Wirkt auf
Dashboard und öffentlichen Export.

## `export` — Öffentlicher Snapshot

| Schlüssel | Default | Bedeutung |
|---|---|---|
| `enabled` | `true` | **`false` = kompletter Aus** (kein Snapshot, kein Push). Fehlender Schlüssel = `true` (abwärtskompatibel) |
| `dir` | `export` | Lokales Ausgabe-Verzeichnis (`index.html` + `data.json`) |
| `hours` | `168` | Auswertungsfenster des Snapshots (7 Tage) |
| `target.method` | `none` | `none` = nur lokal — oder `sftp` (Passwort/Key), `rsync` (eigener Server) |
| `target.host` / `port` / `user` | — | SSH/SFTP-Ziel |
| `target.path` | `/` | Zielordner (bei Chroot-Zugang: Chroot-Root) |
| `target.password_file` | — | Zeiger auf Passwort-Datei — **chmod 600, außerhalb des Repos**. Alternativ `target.key` (SSH-Private-Key) statt Passwort |

**Whitelist-Prinzip:** Der Snapshot enthält ausschließlich Aggregate
(Zählungen, Verteilungen, Matrix) plus öffentliche Advert-Infos der
Knoten (Name/Typ/Position) und den Observer-Status. Rohpakete,
Nachrichteninhalte, Absendernamen und private Kanal-Namen verlassen den
Host **nie** — die Export-Queries sind die Whitelist und werden durch
Tests erzwungen.

**Push-Details, Webspace-Vorbereitung, Abschalten:** → **`docs/export.md`**

## Sicherheit & Privacy (Zusammenfassung)

- `config.yaml`: Rechte `600`, niemals committen (private Keys!).
- Passwort-Dateien für den Export-Push: außerhalb des
  Projektverzeichnisses, `600`, für den Service-User lesbar.
- Die Detail-DB bleibt lokal; öffentlich geht nur, was du aktiv
  einschaltest (Snapshot-Whitelist bzw. MQTT-Feeds).
- MQTT-Uplinks an Community-Plattformen (z. B. meshcore-analyzer.eu)
  sind ein separater, unabhängig schaltbarer Weg — Konfiguration läuft
  in Open_Hop: → `docs/observer-feed.md`

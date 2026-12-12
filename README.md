# Meshcore_Monitor

[![Tests](https://github.com/DL4FLY/meshcore-monitor/actions/workflows/tests.yml/badge.svg)](https://github.com/DL4FLY/meshcore-monitor/actions/workflows/tests.yml)

**Passiver MeshCore-Observer mit lokalem Dashboard und öffentlicher
Aggregat-Auswertung.**

Meshcore_Monitor horcht passiv auf ein MeshCore-Funknetz (via Open_Hop
+ KISS-Modem), dekodiert den Traffic lokal und macht ihn auswertbar:

- **Kanalanalyse** — welche Kanäle genutzt werden; Kollisionen der
  1-Byte-Kanal-Hashes werden per MAC-Verifikation exakt aufgelöst
- **Regionenanalyse** — Transport-Codes werden auf Regions-Scopes
  aufgelöst (z. B. `de-bw-ka`)
- **Hop- & Herkunftsanalyse** — wie viele Repeater ein Paket lief,
  woher es kommt (Pfad-Ursprünge, über Hash-Varianten zusammengeführt)
- **Knotentabelle** — Namen, Typ, Position aus Advert-Paketen
- **Signalanalyse** — SNR/RSSI-Verteilung, Link-Qualität je Station,
  Typ-Filter
- **Lokales Web-Dashboard** (FastAPI): Übersicht / Auswertung /
  Matrix (Kanal × Region mit Drill-down) / Knoten / Änderungs-Log
- **Öffentlicher Snapshot** — whitelisted statische Seite (nur
  Aggregate), alle 15 Minuten per SFTP/rsync auf jeden Webspace
  pushbar

## Privacy by Design

Die Detail-Datenbank (Rohpakete) bleibt **ausschließlich lokal** auf
dem Observer-Host. Der öffentliche Export ist eine **Whitelist**:
ausschließlich aggregierte Zählwerte (Kanäle, Regionen, Hops, SNR-
Verteilung) plus öffentliche Advert-Informationen der Knoten (Name,
Typ, Position). **Keine Nachrichteninhalte, keine Absendernamen,
keine Rohpakete** — die Export-Queries sind im Code dokumentiert und
durch Tests abgesichert.

### Öffentliche Observer-Feeds (optional)

Zusätzlich zum lokalen Export kann der Observer den Traffic an offene
Community-Analysen melden (z. B. **meshcore-analyzer.eu** — EU-Standard
seit 2026; der frühere Server meshcorenetz.de wurde zum 10.11.2026
abgeschaltet). Dort erscheinen Karten, Pfad-Gesundheit und Coverage
für alle. Der Uplink läuft über Open_Hops MQTT-Broker-Konfiguration
(JWT-Authentifizierung über die vorhandene Knoten-Identität — kein
Token-Management), ist **optional** und lässt sich pro Pakettyp filtern
(`disallowed_packet_types`). Copy-Paste-Config, Privacy-Abwägungen und
alle alternativen Ziele: **`docs/observer-feed.md`**.

## Architektur

```
KISS-Modem (z. B. XIAO nRF52840 + Wio-SX1262, 868 MHz)
        │  USB-Serial @ 115200
        ▼
Open_Hop (Modus „monitor" — empfängt, sendet NIE)
        │  MQTT (Format meshcoretomqtt, nur localhost)
        ▼
Mosquitto ──► meshcore-monitor (Ingest: Dekodierung → SQLite/WAL)
                    │
                    ├──► meshcore-monitor-web  (Dashboard, LAN/VPN)
                    └──► export (Timer, 15 min) ──SFTP/rsync──►
                         öffentliche statische Seite
```

Der Dekoder arbeitet direkt auf dem MQTT-Rohformat — Wire-Format,
Kanal-Keys, MAC-Auflösung und Transport-Codes sind dokumentiert in
`docs/protokoll.md` und durch Tests gegen echte Funk-Mitschnitte
(`tests/vectors.json`) abgesichert.

## Hardware

| Komponente | Beispiel |
|---|---|
| Rechner | Raspberry Pi 3/4/5 — oder beliebiges Linux (x86/ARM, Proxmox-VM/LXC mit USB-Durchreichung) |
| Funk-Modem | Seeed XIAO nRF52840 + Wio-SX1262 (868 MHz) |
| Antenne | 868-MHz-Antenne (dimensioniert & positionaliert — das macht mehr als alle Software) |
| Software | Raspberry Pi OS / Debian, Python ≥ 3.11 |

Das Modem wird mit der **offiziellen MeshCore-Firmware** in der Rolle
**„KISS Radio Modem"** geflasht (<https://flasher.meshcore.io>,
Chrome/Edge). Open_Hop läuft im Modus **monitor** — der Observer
sendet selbst nie.

## Installation

**Neuling?** `docs/onboarding.md` ist der Kurzeinrichter: Hardware
(Was du brauchst) → Modem flashen → Installation.

**Voraussetzungen:** Debian-basiertes Linux mit `systemd` (Raspberry Pi
OS, Debian, DietPi, Proxmox-LXC), root-Zugang, Internet, XIAO per
USB-Datenkabel am Rechner (erscheint als `/dev/serial/by-id/…`).

```bash
git clone https://github.com/DL4FLY/meshcore-monitor.git
cd meshcore-monitor
sudo ./install.sh     # assistiert: Observer-Name, IATA-Code, Frequenz,
                      # Modem-Erkennung, öffentliche Feeds, Ports
sudo ./doctor.sh      # Healthcheck: Services, Modem, MQTT-Fluss, DB,
                      # Web, Passive-Garantie, externe Feeds
```

Der Installer übernimmt den kompletten Stack: Systempakete, lokalen
MQTT-Broker (nur localhost), **Open_Hop** (neuester Release-Tag via
offizielles `manage.sh`; vorhandene Installationen werden **übernommen**
statt neu gebaut) sowie Monitor-Ingest, Web-Dashboard und
Export-Timer. Der Observer sendet dabei **nie Funk**: Open_Hop läuft
im Monitor-Modus, Neighbor-Publishing wird hart deaktiviert.

Ohne Rückfragen (z. B. für Test-Installationen):

```bash
sudo IATA_CODE=FKB OBSERVER_NAME=DEIN-OBS \
  FEED_ANALYZER_EU=yes ./install.sh --non-interactive
./install.sh --dry-run --non-interactive   # nur Plan anzeigen
```

Uneigentlich: `install.sh` erneut ausführen (nach `git pull` im
Checkout) aktualisiert die Dateien und startet die Services neu —
`config.yaml` und Daten bleiben unangetastet.

`doctor.sh` meldet **PASS/WARN/FAIL** pro Prüfung und Exit-Code
0/1/2 — geeignet auch als überwachungsskript (Cron).

## Konfiguration

`config.example.yaml` → `config.yaml` kopieren und anpassen. Kernpunkte:

- `mqtt.topics` — Observer-Feed aus Open_Hop (`meshcore/<IATA>/+/packets`)
- `channels.known` — Kanalnamen zur Hash-Ableitung (Hashtag-Kanäle)
- `channels.static` — **private Kanal-Keys: bleiben lokal, nie committen**
- `regions.names` — Regions-Scopes für die Transport-Code-Auflösung
- `web` — Dashboard-Bind-Adresse/Port (Firewall beachten)
- `export` — öffentlicher Snapshot & Push-Ziel (`method: none` = nur
  lokal; `enabled: false` = komplett aus) — Details in `docs/export.md`

## Tests

```bash
python3 -m unittest discover     # offline lauffähig; Export-Rendering benötigt jinja2
```

Die Tests laufen bewusst auch **ohne** Third-Party-Pakete (stdlib-only;
paho/yaml/jinja2/Crypto sind lazy importiert). GitHub Actions fährt sie
bei jedem Push gegen Python 3.11–3.14 — siehe Workflow
`.github/workflows/tests.yml`.

`tests/vectors.json` enthält echte, funk-abgegriffene Mitschnitte
(verschlüsselte Payloads + offene Metadaten) aus dem Mesh Karlsruhe
als Regressionsvektoren — öffentlich über die Luft gesendete Daten.
Ein Generator-Skript zum Neu-Erzeugen aus dem eigenen Mesh ist
geplant (`tests/generate_vectors.py`).

## Dokumentation

- `docs/observer-feed.md` — Observer-Uplink an meshcore-analyzer.eu
  & Co: Config, Privacy-Filter, Passiv-Warnung, alternative Ziele
- `docs/onboarding.md` — Kurzeinrichter für einen eigenen Observer
  (Hardware → Flashen → Installation)
- `docs/configuration.md` — vollständige Referenz von `config.yaml`
- `docs/export.md` — öffentlicher Snapshot: Ziel einstellen, Webspace
  vorbereiten, abschalten
- `docs/protokoll.md` — MeshCore-Wire-Format, Kanal-Keys,
  MAC-Auflösung, Transport-Codes *(in Arbeit)*
- `docs/installation.md` *(in Arbeit)*
- `docs/privacy.md` *(in Arbeit)*
- `docs/xiao-kopplung.md` — XIAO flashen & anbinden *(in Arbeit)*

## Verwandte Projekte

- [MeshCore](https://meshcore.io) — Mesh-Funkprotokoll (MIT)
- [Open_Hop](https://github.com/openhop-dev/openhop_repeater) —
  Observer-/Gateway-Software (MQTT-Feed)
- [MeshCore-Flasher](https://flasher.meshcore.io) — offizieller
  Firmware-Flasher (Rolle „KISS Radio Modem")
- [Kanalkatalog](https://github.com/marcelverdult/meshcore-channels) —
  Community-Katalog (CC0), in `seed/` gespiegelt

## Lizenz

MIT — siehe [LICENSE](LICENSE) und [NOTICE](NOTICE).
MeshCore, Open_Hop und der Kanalkatalog sind eigene Projekte ihrer
jeweiligen Autorinnen und Autoren.
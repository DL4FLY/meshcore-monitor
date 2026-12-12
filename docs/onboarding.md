# Eigenen Observer aufstellen — Kurzeinrichter

Für alle, die im KA-Mesh-Netz (oder einem anderen MeshCore-Netz im
EU/UK-Narrow-Bereich) einen eigenen **Empfangsknoten** betreiben wollen,
um die Karte für alle besser zu machen: Jeder Observer erhöht die
Dichte — und damit, welche Repeater die öffentlichen Analysen überhaupt
sehen.

Ein Observer **hört nur mit und sendet nie Funk** (Monitor-Modus; das
Skript deaktiviert sendende Funktionen hart mit). Er erfasst den
Traffic seines Empfangsbereichs lokal, macht ihn im Web-Dashboard
auswertbar und kann (optional) an die offenen Community-Analysen
melden.

---

## Was du brauchst

| Teil | Beispiel / Hinweis |
|---|---|
| Rechner | Raspberry Pi 3/4/5 — oder jedes Linux mit `systemd` (x86/ARM, auch VM/LXC mit USB-Durchreichung) |
| Funk-Modem | Seeed **XIAO nRF52840 + Wio-SX1262 Kit (868 MHz)**, SKU 102010710 |
| Antenne | 868-MHz-Antenne — **Position und Höhe schlagen Elektronik.** Draußen/Dach/Fensterbank, vertikal, möglichst hoch und mit freier Sicht Richtung Netz |
| Verbindung | USB-**Datenkabel** (manche sind nur Ladekabel!), Internet per LAN/WLAN |
| Aufwand/Kosten | ~30 Minuten Einrichtung + ~80–120 € (je nach Pi) |

## Schritt 1 — Modem-Flashen (~10 Min)

1. XIAO per USB am Rechner (oder Laptop mit Chrome/Edge) anschließen.
2. <https://flasher.meshcore.io> öffnen → aktuelles Release wählen →
   Rolle **„KISS Radio Modem"** flashen.
3. XIAO wieder abstecken und am Zielpi einstecken — er erscheint dann
   als `/dev/serial/by-id/…` (das erkennt der Installer automatisch).

Details zum Board und zur Firmware: offizielle MeshCore-Doku
(<https://docs.meshcore.io>) und das Observer-Wiki
(<https://wiki.meshcore.kiwi/community/observers>).

## Schritt 2 — Installieren (~15 Min, ein Skript)

```bash
git clone https://github.com/DL4FLY/meshcore-monitor.git
cd meshcore-monitor
sudo ./install.sh      # stellt Rückfragen — einfach den Defaults folgen
sudo ./doctor.sh       # Healthcheck: PASS/WARN/FAIL pro Prüfung
```

Der Installer übernimmt den kompletten Stack: Systempakete, lokalen
MQTT-Broker (nur localhost), **Open_Hop** (im Modus `monitor`; eine
vorhandene Open_Hop-Installation wird **übernommen**, nicht neu
gebaut) sowie Monitor-Ingest, Web-Dashboard und Export-Timer.

Rückfragen des Installers (Defaults sind für **KA-Mesh** schon gesetzt):

- **Observer-Name** — z. B. Rufzeichen + Standort (`DL0XXX-HQ`)
- **IATA-Code** — Regions-Code für die Plattformen (Karlsruhe: `FKB`)
- **Frequenz** — Default `869.618` MHz = EU/UK-Narrow = KA-Mesh-Preset
  (SF8, 62.5 kHz, CR8)
- **Öffentliche Feeds** — `meshcore-analyzer.eu` ist der EU-Standard
  (Empfehlung: ja); MeshMapper/LetsMesh/waev frei wählbar. Ob und was
  du an eine Plattform meldest, entscheidest du — die Frage kommt
  einzeln pro Ziel.
- **Kontakt (owner/email)** — für Missbrauchsmeldungen der Plattformen
- **Export-Push** (optional) — den öffentlichen Snapshot (nur Aggregate)
  alle 15 Min auf Webspace/eigenen Server pushen; Default: aus.
  Details, Webspace-Vorbereitung & Abschalten: **`docs/export.md`**.

Ohne Rückfragen (z. B. für Testinstallationen):

```bash
sudo OBSERVER_NAME=DEIN-OBS IATA_CODE=FKB FEED_ANALYZER_EU=yes \
  ./install.sh --non-interactive
./install.sh --dry-run --non-interactive   # nur Plan anzeigen
```

**Aktualisieren später:** `git pull` im Checkout, dann `install.sh`
erneut ausführen — `config.yaml` und Daten bleiben unangetastet.

## Schritt 3 — Prüfen

1. `sudo ./doctor.sh` sollte nur PASS melden (die ersten Minuten nach
   dem Installieren sind Timing-Warnungen normal — einfach erneut
   laufen lassen).
2. **Zeit-Sync prüfen** (wichtig!): `timedatectl` — bei „NTP active:
   no" einmal `sudo timedatectl set-ntp true`. Falsche Uhrzeit führt
   dazu, dass Adverts im Netz verworfen werden.
3. Dashboard im Browser: `http://<pi-ip>:8081` (Port konfigurierbar)
   — nach 15–30 Minuten sollten erste Pakete/Knoten auftauchen.
4. Wenn du meshcore-analyzer.eu aktiviert hast: dein Observer erscheint
   innerhalb weniger Minuten unter <https://meshcore-analyzer.eu/>
   (Beobachter-Liste).

## Gut zu wissen

- **Passiv by Design:** Open_Hop läuft im Modus `monitor`, Neighbor-
  Publishing ist hart deaktiviert — der Knoten erzeugt keinen Funk.
- **Privacy:** Die Detail-DB (Rohpakete, Inhalte) bleibt **lokal** auf
  deinem Observer. Was öffentlich geht (Feeds, optionaler Snapshot),
  sind ausschließlich Daten, die der Observer über die Luft hört, bzw.
  aggregierte Zählwerte (Whitelist — durch Tests abgesichert).
- **Änderungen dokumentieren:** Antenne verstellt, Repeater dazu oder
  abgegangen? Im Dashboard unter `/changes` eintragen — die
  Auswertung zeigt Vorher/Nachher-Fenster.
- **Warnverkehr zählt:** Bevölkerungsschutz-Warnungen (NINA/Warncaster,
  DAB+-Einspeisungen) sind legitimer Traffic und werden mitgezählt.

## Wo du Hilfe bekommst

- Telegram-Gruppe **meshcorede** (DE-Community)
- Kanal **#karlsruhe** im MeshCore-Netz bzw. <https://ka-mesh.de>
- Repo-Infos: `README.md`, `docs/observer-feed.md` (Feed-Ziele &
  Privacy-Details)

Viel Spaß beim Hören — und danke, dass du die Karte für alle mit-
aufbaust!

# Öffentlicher Export — Snapshot & Push-Ziel

Dieses Dokument erklärt, was der öffentliche Export enthält, wo das
Ziel eingestellt wird, wie man ihn **abschaltet** und wie man einen
eigenen Webspace als Ziel vorbereitet. Alle Angaben sind verallgemeinert
— konkrete Hostnamen/Konten stehen bewusst nicht hier (siehe
`docs/configuration.md` für das vollständige Config-Schema).

## Was der Snapshot enthält (Whitelist)

Alle 15 Minuten erzeugt `meshcore_monitor/export.py` einen statischen
Snapshot im lokalen `export/`-Ordner (`index.html` + `data.json` +
`widget.html`):

- Traffic-Zählungen (Pakete/24 h, Stundenverlauf), Paketarten,
  Kanal-/Regionen-Anteile (Kanalnamen-Kollisionen pro MAC-Name
  getrennt; anonyme Pakete auf geteilten Hashes als `0xNN (gemischt)`)
- Hop- und Herkunftsverteilungen, SNR-Histogramm, Matrix Kanal × Region
- öffentliche Advert-Informationen der Knoten (Name, Typ, Position)
- Observer-Status (Uptime, Noise Floor)

**Verlassen den Host nie:** Rohpakete, Nachrichteninhalte,
Absendernamen, private Kanal-Namen. Die Export-Queries **sind** die
Whitelist — im Code dokumentiert und durch Tests erzwungen
(`tests/test_export.py`).

## Kompakt-Widget für Homepages

`widget.html` ist eine schlanke, selbstständige Seite (kein Navigation
- Framework) mit dem 24-h-Paketezähler und zwei Kreisdiagrammen
(Paketarten, Kanäle — pro MAC-Name getrennt). Die Kreisdiagramme nutzen
dasselbe Zeitfenster wie der Snapshot (Standard 168 h), damit die
Homepage keinen anderen Spitzenkanal nennt als die öffentliche
Auswertung. Einbettung per iframe:

```html
<iframe src="https://ka-mesh.de/live/widget.html"
        width="740" height="300" style="border:0" loading="lazy"></iframe>
```

Das Widget nutzt dieselben aggregierten Daten wie der Snapshot (gleiche
Whitelist, keine Inhalte/Rohpakete, private Kanalnamen anonym) und wird
wie der Rest im 15-Minuten-Takt neu erzeugt. Auf der Schul-Observer-
Seite unter `/live/widget.html`, auf der HQ-Seite unter `/live/hq/widget.html`.

## Wo das Ziel eingestellt wird

Pro Observer in der `config.yaml`, Block `export` (Schema-Tabelle:
`docs/configuration.md`):

```yaml
export:
  enabled: true            # false = kompletter Aus (siehe „Abschalten")
  target:
    method: sftp           # none | sftp | rsync
    host: ssh.example.org  # Ziel-Host
    port: 22
    user: snapshot         # Ziel-Benutzer
    path: /mesh-monitor    # Zielordner (bei Chroot: der Chroot-Root)
    password_file: /etc/meshcore-monitor/sftp.pass   # chmod 600!
    # Alternativ zum Passwort:  key: ~/.ssh/observer_push
```

Beim Setup fragt `install.sh` denselben Wert ab (Abschnitt
„Öffentlicher Export-Push", Default: **nein** — also aus) oder über
Env-Variablen: `EXPORT_PUSH`, `EXPORT_METHOD`, `EXPORT_HOST`,
`EXPORT_PORT`, `EXPORT_USER`, `EXPORT_PATH`, `EXPORT_PWFILE`.

Manueller Test (ohne auf den Timer zu warten):

```bash
venv/bin/python -m meshcore_monitor.export --config config.yaml --push
```

`Push OK (N Dateien, Versuch 1)` im Log = Ziel erreicht. Bei Netzwerk-
Problemen werden 3 Versuche mit 20 s Pause wiederholt.

## Abschalten (drei Stufen)

1. **Kein Upload, lokaler Snapshot bleibt:** `target.method: none`
   — das ist die Default-Einstellung; der Installer fragt „Ziel
   einrichten?" mit Default-Nein ab.
2. **Kompletter Aus (kein Snapshot, kein Push):** `enabled: false`
   — der Timer feuert weiter, der Export-Service steigt sofort ohne
   Arbeit wieder aus.
3. **Timer ganz ab:** `sudo systemctl disable --now
   meshcore-monitor-export.timer` — wenn überhaupt nichts mehr
   automatisch laufen soll.

## Eigenen Webspace als Ziel vorbereiten (die letzte Meile)

Der Snapshot wird in ein **Verzeichnis** auf dem Ziel gepusht; dass
dieses Verzeichnis als Web-Seite erreichbar wird, ist Sache des Ziels:

1. **Ordner anlegen** auf dem Webspace (z. B. `/mesh-monitor`; bei
   Chroot-Zugang ist das der Root des Chroots — der SFTP-Login sieht
   nur diesen Unterordner).
2. **Web-zugänglich machen:** das Verzeichnis per Panel/CMS/Redirect mit
   einer Seite oder einem Unterverzeichnis der eigenen Domain verlinken
   (z. B. `https://example.org/mesh/` → `/mesh-monitor/`). Wo dieser
   Schritt hängt, entscheidet der Hoster — typische Fälle:
   Panel-Einstellung „Webspace"/Subdomain/Alias.
3. **Passwort-Datei anlegen** (nur bei Passwort-Auth; **außerhalb** des
   Projektverzeichnisses, damit sie kein Sync/Backup/Repo berührt):

   ```bash
   sudo mkdir -p /etc/meshcore-monitor
   sudo tee /etc/meshcore-monitor/sftp.pass   # Passwort eintippen, Enter
   sudo chmod 600 /etc/meshcore-monitor/sftp.pass
   sudo chown root:<service-user> /etc/meshcore-monitor/sftp.pass
   ```

4. **Ziel eintragen** in `config.yaml` (`export.target`) — oder
   `install.sh` erneut ausführen (stellt die Fragen).
5. **Testen:** `--push`-Kommando (oben) → danach die Web-Adresse im
   Browser öffnen; `data.json` muss aktuelle Zeitstempel zeigen.

`rsync` als Methode funktioniert mit jedem SSH-Server mit rsync;
`target.path` ist dann ein Verzeichnis auf dem Server (rsync legt den
Ziel-Ordner an, falls er fehlt).

## Timing & Mechanik

`deploy/systemd/meshcore-monitor-export.timer` (alle 15 Min) triggert
`…export.service` (Oneshot): Snapshot erzeugen → (falls Ziel gesetzt)
pushen. Änderungen an `export`-Werten wirken **beim nächsten Lauf** —
kein Service-Neustart nötig.

## Privacy-Hinweise

- Was öffentlich wird, ist deine Entscheidung: Snapshot-Push und
  MQTT-Feeds sind **unabhängige, einzeln schaltbare** Wege.
- Der Snapshot enthält nur über die Luft empfangene Aggregat-Werte und
  offene Knoten-Infos; die Detail-DB bleibt immer lokal.
- MQTT-Uplink an Community-Analysen (meshcore-analyzer.eu & Co.,
  unverschlüsselt-öffentliche Kanäle): → `docs/observer-feed.md`

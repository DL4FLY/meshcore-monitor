# Observer-Feed: Uplink an offene Analysen-Plattformen

Optionaler Zweit-Feed aus Open_Hop heraus: Neben dem lokalen
Meshcore_Monitor kann der Observer den gehörten Traffic an offene
Community-Analysen melden (z. B. **meshcore-analyzer.eu**, EU-Standard).
Dort werden Karten, Pfad-Gesundheit, Uptime und Coverage für alle
sichtbar — das Ökosystem lebt von der Dichte seiner Observer.

**Der Observer sendet dabei nie Funk** — nur WebSocket/TCP ins Internet.

## Was sich geändert hat (Stand: Dezember 2026)

- **`analyzer.meshcorenetz.de`** (ehemals verbreiteter deutscher
  MQTT-Server): **dauerhaft abgeschaltet am 10.11.2026.** Wer dort
  noch eingetragen war, musste den Observer umstellen.
- **meshcore-analyzer.eu**: aktueller EU-Bezugspunkt (aktiv seit
  August 2026, aus der deutsch-niederländischen Community; ~1.700
  Observer in 31 Ländern, Datenstand wird laufend aktualisiert).
- Weitere EU-taugliche Ziele: **LetsMesh EU**
  (`mqtt-eu-v1.letsmesh.net`), **MeshMapper** (`mqtt.meshmapper.net`),
  **waev** (`mqtt.waev.app`). Open_Hop 1.1.x bringt dafür fertige
  Presets mit; meshcore-analyzer.eu wird als manueller Eintrag
  gepflegt (kein Preset in 1.1.4 enthalten).

## Einrichtung (Open_Hop ≥ 1.1.x)

In `/etc/openhop_repeater/config.yaml`, Abschnitt `mqtt_brokers` —
einen zweiten Broker **zusätzlich** zum lokalen Feed ergänzen:

```yaml
mqtt_brokers:
  iata_code: FKB            # Regions-Code (MeshMapper-Region, siehe unten)
  owner: "euer-name"        # optional, empfohlen
  email: "kontakt@example.org"  # optional, empfohlen (Missbrauchsmeldungen)
  neighbors:
    enabled: false          # WICHTIG für passiven Observer (siehe unten)
  brokers:
    # … bestehender lokaler Broker (Meshcore_Monitor-Ingest) …
    - name: local-pi
      enabled: true
      host: 127.0.0.1
      port: 1883
      transport: tcp
      format: meshcoretomqtt
      retain_status: true
      tls:
        enabled: false

    # NEU: EU-Analysator (meshcore-analyzer.eu)
    - name: analyzer-eu
      enabled: true
      host: mqtt.meshcore-analyzer.eu
      port: 443
      transport: websockets
      audience: mqtt.meshcore-analyzer.eu
      use_jwt_auth: true            # JWT-Signatur mit der Knoten-Identität
      format: meshcoretomqtt        # kanonische MC2MQTT-Topic-Struktur
      retain_status: true
      tls:
        enabled: true
        insecure: false
      # Optional: Privacy-Filter pro Pakettyp (siehe Abschnitt „Privacy")
      # disallowed_packet_types:
      #   - GRP_TXT
      #   - GRP_DATA
```

Aktivieren und prüfen:

```bash
sudo systemctl restart openhop-repeater
journalctl -u openhop-repeater -f     # Broker-Verbindung: "connected"
```

> **Erprobt 12.12.2026** (openhop_repeater 1.1.4, Observer „DB0HHS",
> Region FKB): Verbindungsaufbau per JWT läuft ohne Konfiguration —
> Observer erscheint innerhalb ~1 Minute „Online" auf
> meshcore-analyzer.eu und zählt empfangene Pakete hoch.

**Auth im Detail:** `use_jwt_auth: true` signiert das Broker-JWT mit
der bereits vorhandenen Ed25519-Identität des Observers — kein
Token-Management, keine Passwörter. Die Topics lauten
`meshcore/<IATA>/<observer-public-key>/status` und `.../packets`
(QoS 1, Status retain).

## Warnung: Passivbetrieb

Das `neighbors`-Feature (Nachbarschaftstabelle per MQTT veröffentlichen)
sendet **Zero-Hop-Discovery-Broadcasts über Funk** und kostet
Airtime. Ein Observer gehört funkmäßig nie aktiv → `neighbors.enabled:
false` setzen und bei keinem Broker `neighbors: true` vergeben.

## IATA-/Regions-Code

Der Code identifiziert die **MeshMapper-Region** — nicht zwingend den
nächsten Flughafen. Für die Region Karlsruhe/Baden ist `FKB` (Baden
Airpark) hinterlegt. Nach dem Uplink prüfen, ob der Observer auf
meshcore-analyzer.eu (beim Observer Onboarding bzw. in der
Observer-Liste) auftaucht.

## Privacy — was wird öffentlich sein?

Observer-Feeds sind per Design offen. Im Detail:

| Daten | Sichtbarkeit | Anmerkung |
|---|---|---|
| Adverts (Name, Typ, Position) | öffentlich | Grundlage für alle Karten |
| Flood-/Pfad-Metadaten (REQ, ACK, PATH, TRACE, Hops, SNR) | öffentlich | Kernzweck der Analysen |
| Kanalnachrichten (GRP_TXT/GRP_DATA) | Ciphertext öffentlich | Inhalte **offener Hashtag-Kanäle** sind auf der Plattform lesbar (Keys per Design aus dem Namen ableitbar); private Kanäle bleiben unlesbar, solange der Key geheim bleibt |
| Direktnachrichten (TXT_MSG) | nur Metadaten | inhaltlich Ende-zu-Ende-verschlüsselt |

Sollen Kanalinhalte nicht öffentlich sein, filtert
`disallowed_packet_types` pro Broker (gültige Typen: `REQ, RESPONSE,
TXT_MSG, ACK, ADVERT, GRP_TXT, GRP_DATA, ANON_REQ, PATH, TRACE,
RAW_CUSTOM`). Die Pfad-/Traffic-Gesundheit funktioniert dann weiterhin;
entfallen auf der Plattform nur Kanal-Statistiken und -Inhalte.

**Empfehlung:** Default = unverfiltert (Community-Norm, maximaler
Mehrwert für das Netz). Der Installer richtet die Feeds unverfiltert
ein; für privacy-bewusste Installationen lässt sich `disallowed_packet_types`
manuell in der Open_Hop-Broker-Config nachrüsten (Beispiel oben).

## Alternative bzw. zusätzliche Ziele

| Ziel | Broker (Port 443, WebSockets+TLS) | Format in Open_Hop | Zugang |
|---|---|---|---|
| meshcore-analyzer.eu | `mqtt.meshcore-analyzer.eu` | `meshcoretomqtt` | manueller Eintrag (oben) |
| LetsMesh EU | `mqtt-eu-v1.letsmesh.net` | `letsmesh` | Preset: `brokers: [{preset: letsmesh}]` (Index 0 = EU) |
| MeshMapper | `mqtt.meshmapper.net` | `letsmesh` | Preset: `brokers: [{preset: meshmapper}]` |
| waev | `mqtt.waev.app` | `waev` | Preset: `brokers: [{preset: waev}]` |

Mehrere Broker gleichzeitig sind möglich (unabhängige Connections
pro Broker). Für deutsche Netze sind meshcore-analyzer.eu und/oder
MeshMapper sinnvolle Ziele; LetsMesh EU deckt dieselbe Region ab.
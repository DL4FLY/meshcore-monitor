#!/usr/bin/env bash
# =====================================================================
# doctor.sh — Meshcore_Monitor: Read-only-Gesundheitscheck
# =====================================================================
# Prüft den kompletten Observer-Stack und meldet PASS / WARN / FAIL:
#
#   • systemd-Services (mosquitto, openhop-repeater, meshcore-monitor,
#     meshcore-monitor-web, Export-Timer)
#   • KISS-Modem (XIAO unter /dev/serial/by-id)
#   • Open_Hop-Config: Monitor-Modus, KISS, PASSIV-Garantie
#     (neighbors deaktiviert), Broker-Einträge
#   • MQTT-Datenfluss (Pakete kommen im lokalen Broker an)
#   • Datenbank-Aktualität (letztes Paket)
#   • Web-Dashboard erreichbar
#   • Öffentliche Feeds verbunden (WebSocket/TCP steht)
#
# Aufruf:  sudo ./doctor.sh [--install-dir DIR] [--no-network]
#
# Exit-Codes: 0 = alles gut, 1 = Warnungen, 2 = Fehler
# =====================================================================
set -uo pipefail

INSTALL_DIR="/opt/meshcore-monitor"
OPENHOP_DIR="/opt/openhop_repeater"
OPENHOP_CONFIG="/etc/openhop_repeater/config.yaml"
MQTT_WINDOW=20          # Sekunden zum Lauschen am lokalen Broker
DB_MAX_AGE=1200         # max. Paket-Alter in Sekunden (Batching + Ruhepausen)
NO_NETWORK=0

PASS=0; WARN=0; FAIL=0
if [ -t 1 ]; then
    C_G=$'\033[32m'; C_Y=$'\033[33m'; C_R=$'\033[31m'; C_B=$'\033[1m'; C_0=$'\033[0m'
else
    C_G=""; C_Y=""; C_R=""; C_B=""; C_0=""
fi

ok()   { PASS=$((PASS+1)); printf '%s✓%s %s\n' "$C_G" "$C_0" "$*"; }
warn() { WARN=$((WARN+1)); printf '%s!%s %s\n' "$C_Y" "$C_0" "$*"; }
bad()  { FAIL=$((FAIL+1)); printf '%s✗%s %s\n' "$C_R" "$C_0" "$*"; }
info() { printf '  %s\n' "$*"; }
section() { printf '\n── %s%s%s\n' "$C_B" "$*" "$C_0"; }

while [ $# -gt 0 ]; do
    case "$1" in
        --install-dir) INSTALL_DIR="${2:?}"; shift ;;
        --install-dir=*) INSTALL_DIR="${1#*=}" ;;
        --no-network) NO_NETWORK=1 ;;
        --help|-h)
            sed -n '2,24p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
            exit 0 ;;
        *) printf 'Unbekannte Option: %s\n' "$1" >&2; exit 2 ;;
    esac
    shift
done

MON_PY="$INSTALL_DIR/venv/bin/python"
OH_PY="$OPENHOP_DIR/venv/bin/python"
have_sudo=0
if [ "$(id -u)" = 0 ]; then have_sudo=1
elif sudo -n true 2>/dev/null; then have_sudo=1
fi

printf '%sMeshcore_Monitor Doctor%s — %s\n' "$C_B" "$C_0" "$(date '+%Y-%m-%d %H:%M:%S')"
info "Host: $(hostname) — Installationsverzeichnis: $INSTALL_DIR"

# ---------------- Services ----------------
section "Systemd-Services"
check_service() {  # check_service UNIT(ja|nein) — UNIT mit Endung, z. B. foo.service
    local unit="$1" required="$2"
    if systemctl list-unit-files "$unit" --no-legend 2>/dev/null | grep -q .; then
        if systemctl is-active --quiet "$unit"; then
            ok "$unit läuft"
        else
            if [ "$required" = ja ]; then
                bad "$unit läuft NICHT — journalctl -u $unit -n 20"
            else
                warn "$unit läuft nicht"
            fi
        fi
    else
        if [ "$required" = ja ]; then
            bad "$unit nicht installiert"
        else
            warn "$unit nicht installiert (optional)"
        fi
    fi
}
check_service mosquitto.service ja
check_service openhop-repeater.service ja
check_service meshcore-monitor.service ja
check_service meshcore-monitor-web.service ja
check_service meshcore-monitor-export.timer nein

if systemctl list-unit-files meshcore-monitor-export.timer --no-legend 2>/dev/null | grep -q .; then
    info "Export-Timer (Zustand): $(systemctl is-active meshcore-monitor-export.timer 2>/dev/null || echo '?') — nächster Lauf: $(systemctl list-timers meshcore-monitor-export.timer --no-pager 2>/dev/null | sed -n 2p | sed 's/  */ /g' | cut -d' ' -f1-4 || echo '?')"
fi

# ---------------- KISS-Modem ----------------
section "KISS-Modem (XIAO)"
XIAO=""
for d in /dev/serial/by-id/usb-Seeed*nRF52840* /dev/serial/by-id/*nRF52840*if00; do
    [ -e "$d" ] && XIAO="$d" && break
done
if [ -n "$XIAO" ]; then
    ok "XIAO erkannt: $XIAO → $(readlink -f "$XIAO" 2>/dev/null || echo '?')"
else
    warn "Kein XIAO unter /dev/serial/by-id gefunden — Modem angesteckt? Geflasht (Role 'KISS Radio Modem')?"
fi

# ---------------- Open_Hop-Config ----------------
section "Open_Hop-Config"
if [ ! -f "$OPENHOP_CONFIG" ]; then
    bad "$OPENHOP_CONFIG nicht gefunden"
elif [ "$have_sudo" != 1 ]; then
    warn "Config nicht lesbar (kein root/sudo) — für vollständigen Check: sudo ./doctor.sh"
elif [ ! -x "$OH_PY" ]; then
    warn "Open_Hop-venv-python fehlt ($OH_PY) — Config-Prüfe übersprungen"
else
    OH_OUT="$(sudo -n "$OH_PY" - "$OPENHOP_CONFIG" <<'PYEOF' 2>&1
import sys, yaml
d = yaml.safe_load(open(sys.argv[1], encoding="utf-8")) or {}
rt = d.get("radio_type")
kiss = d.get("kiss") or {}
rep = d.get("repeater") or {}
mb = d.get("mqtt_brokers") or {}
nb = (mb.get("neighbors") or {}).get("enabled")
brokers = mb.get("brokers") or []
print(f"radio_type={rt}")
print(f"kiss_port={kiss.get('port')}")
print(f"mode={rep.get('mode')}")
print(f"node={rep.get('node_name')}")
print(f"iata={mb.get('iata_code')}")
print(f"neighbors={nb}")
for b in brokers:
    if isinstance(b, dict):
        print(f"broker={b.get('name')}|{b.get('host')}|{b.get('enabled')}")
PYEOF
)"
    if [ $? -ne 0 ]; then
        bad "Open_Hop-Config konnte nicht gelesen werden:"
        info "$OH_OUT"
    else
        rt="$(printf '%s\n' "$OH_OUT" | sed -n 's/^radio_type=//p')"
        kport="$(printf '%s\n' "$OH_OUT" | sed -n 's/^kiss_port=//p')"
        mode="$(printf '%s\n' "$OH_OUT" | sed -n 's/^mode=//p')"
        node="$(printf '%s\n' "$OH_OUT" | sed -n 's/^node=//p')"
        iata="$(printf '%s\n' "$OH_OUT" | sed -n 's/^iata=//p')"
        nb="$(printf '%s\n' "$OH_OUT" | sed -n 's/^neighbors=//p')"

        [ "$rt" = kiss ] && ok "radio_type=kiss" \
            || bad "radio_type=$rt (erwartet: kiss)"
        [ "$mode" = monitor ] && ok "Monitor-Modus (sendet kein Funk)" \
            || bad "Modus=$mode (erwartet: monitor — Observer darf nicht senden!)"
        [ "$nb" = False ] && ok "Neighbor-Publishing deaktiviert (Passiv-Garantie)" \
            || bad "neighbors.enabled=$nb (MUSS False sein — würde Funk senden!)"
        if [ -n "$XIAO" ] && [ -n "$kport" ]; then
            kreal="$(readlink -f "$XIAO" 2>/dev/null || echo "$XIAO")"
            preal="$(readlink -f "$kport" 2>/dev/null || echo "$kport")"
            if [ -e "$kport" ]; then
                ok "KISS-Port $kport existiert"
            else
                bad "KISS-Port $kport exist nicht (XIAO: $kreal)"
            fi
        fi
        info "Observer: $node — IATA: $iata"
        REMOTE_HOSTS="$(printf '%s\n' "$OH_OUT" | sed -n 's/^broker=[^|]*|\([^|]*\)|.*/\1/p' | grep -v '^$' | grep -v '127\.0\.0\.1' || true)"
        BROKER_NAMES="$(printf '%s\n' "$OH_OUT" | sed -n 's/^broker=\([^|]*\)|.*/\1/p' | tr '\n' ' ')"
        info "Broker: ${BROKER_NAMES:-keine}"
        printf '%s\n' "$OH_OUT" | grep -q '^broker=local-pi|' \
            && ok "lokaler Feed (local-pi) eingetragen" \
            || bad "local-pi-Broker fehlt — Meshcore_Monitor bekommt nichts"
    fi
fi

# ---------------- MQTT-Datenfluss ----------------
section "MQTT-Datenfluss (lokaler Broker)"
if [ "$NO_NETWORK" = 1 ]; then
    info "übersprungen (--no-network)"
elif [ -x "$MON_PY" ]; then
    MQTT_N="$("$MON_PY" - "$MQTT_WINDOW" <<'PYEOF' 2>/dev/null
import sys, time
import paho.mqtt.client as mqtt
window = int(sys.argv[1])
n = 0
def on_message(c, u, m):
    global n
    n += 1
cl = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2)
cl.on_message = on_message
try:
    cl.connect("127.0.0.1", 1883)
    cl.subscribe("meshcore/#")
    cl.loop_start()
    time.sleep(window)
    cl.loop_stop()
except Exception:
    print(-1)
    sys.exit(0)
print(n)
PYEOF
)"
    else
    MQTT_N="$(timeout "$MQTT_WINDOW" mosquitto_sub -h 127.0.0.1 -t 'meshcore/#' 2>/dev/null | wc -l | tr -d ' ')"
fi
if [ "${MQTT_N:-x}" = "-1" ]; then
    bad "MQTT-Verbindung zu 127.0.0.1:1883 fehlgeschlagen"
elif [ "${MQTT_N:-0}" -gt 0 ] 2>/dev/null; then
    ok "$MQTT_N Nachrichten in ${MQTT_WINDOW}s — Datenfluss lebt"
else
    warn "0 Nachrichten in ${MQTT_WINDOW}s — bei sehr ruhigem Netz normal, sonst Open_Hop/XIAO prüfen"
fi

# ---------------- Datenbank ----------------
section "Datenbank"
if [ ! -x "$MON_PY" ]; then
    warn "$MON_PY fehlt — DB-Check übersprungen"
elif [ ! -f "$INSTALL_DIR/data/monitor.db" ]; then
    warn "Keine DB unter $INSTALL_DIR/data/monitor.db (noch keine Daten?)"
else
    DB_OUT="$("$MON_PY" - "$INSTALL_DIR/data/monitor.db" "$DB_MAX_AGE" <<'PYEOF' 2>/dev/null
import sqlite3, sys, time
con = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
max_age = int(sys.argv[2])
row = con.execute("SELECT COUNT(*), MAX(ts) FROM packets").fetchone()
n, latest = row
if not latest:
    print("EMPTY 0 0")
else:
    age = int(time.time() - latest)
    print("OK" if age <= max_age else "STALE", n, age)
PYEOF
)"
    case "$DB_OUT" in
        OK*)
            ok "DB aktuell: $(printf '%s' "$DB_OUT" | awk '{print $2}') Pakete, letztes vor $(printf '%s' "$DB_OUT" | awk '{print $3}')s" ;;
        STALE*)
            warn "Letztes Paket ist ${DB_MAX_AGE}s+ alt (Batching/Netzruhe oder Störung — Services prüfen)" ;;
        EMPTY*)
            warn "DB leer — noch keine Pakete dekodiert" ;;
        *)
            bad "DB-Abfrage fehlgeschlagen" ;;
    esac
fi

# ---------------- Web-Dashboard ----------------
section "Web-Dashboard"
if [ -x "$MON_PY" ] && [ -f "$INSTALL_DIR/config.yaml" ]; then
    WPORT="$("$MON_PY" - "$INSTALL_DIR/config.yaml" <<'PYEOF' 2>/dev/null
import sys, yaml
d = yaml.safe_load(open(sys.argv[1], encoding="utf-8")) or {}
print((d.get("web") or {}).get("port", 8081))
PYEOF
)"
    [ -z "$WPORT" ] && WPORT=8081
    if curl -fsS --max-time 5 -o /dev/null "http://127.0.0.1:${WPORT}/"; then
        ok "Dashboard erreichbar: http://127.0.0.1:${WPORT}/"
    else
        bad "Dashboard antwortet nicht auf http://127.0.0.1:${WPORT}/"
    fi
else
    warn "Config/venv fehlt — Web-Check übersprungen"
fi

# ---------------- Öffentliche Feeds ----------------
section "Öffentliche Feeds (extern verbunden?)"
if [ "$NO_NETWORK" = 1 ]; then
    info "übersprungen (--no-network)"
elif [ -z "${REMOTE_HOSTS:-}" ]; then
    info "keine externe Broker konfiguriert (nur lokaler Feed)"
else
    while IFS= read -r h; do
        [ -z "$h" ] && continue
        # Alle Addressfamilien prüfen (getent hosts liefert je nach
        # Resolver nur v6 ODER v4 — ahosts nimmt beide, Duplicates raus)
        ips="$(getent ahosts "$h" 2>/dev/null | awk '{print $1}' | sort -u | paste -sd'|' -)"
        if [ -z "$ips" ]; then
            warn "$h: DNS nicht auflösbar"
        elif ss -tn state established 2>/dev/null | grep -Eq "$ips|$h"; then
            ok "$h verbunden"
        else
            warn "$h: keine aktive Verbindung ($ips aufgelöst, aber kein offener Socket)"
        fi
    done <<< "$REMOTE_HOSTS"
fi

# ---------------- Fazit ----------------
section "Fazit"
printf '  %sPASS: %d%s   %sWARN: %d%s   %sFAIL: %d%s\n' \
    "$C_G" "$PASS" "$C_0" "$C_Y" "$WARN" "$C_0" "$C_R" "$FAIL" "$C_0"
if [ "$FAIL" -gt 0 ]; then
    printf '%sErkennbare Fehler — siehe oben.%s\n' "$C_R" "$C_0"
    exit 2
elif [ "$WARN" -gt 0 ]; then
    printf '%sBetriebsbereit mit Warnungen.%s\n' "$C_Y" "$C_0"
    exit 1
else
    printf '%sAlles grün — Observer läuft passiv und meldet sauber.%s\n' "$C_G" "$C_0"
    exit 0
fi
#!/usr/bin/env bash
# =====================================================================
# install.sh — Meshcore_Monitor: assistierter Observer-Installer
# =====================================================================
# Installiert den kompletten passiven MeshCore-Observer-Stack auf einem
# Debian/Raspbian/DietPi/Proxmox-LXC-System:
#
#   1. Systempakete (python3, mosquitto, git, …)
#   2. Lokaler MQTT-Broker (Mosquitto, ausschließlich localhost)
#   3. Open_Hop Repeater (offizielles manage.sh, neuester Release-Tag;
#      vorhandene Installationen werden übernommen, nicht neu gebaut)
#   4. Meshcore_Monitor (Ingest, Web-Dashboard, Export-Timer)
#
# Der Observer sendet nie Funk: Open_Hop läuft im Monitor-Modus und
# Neighbor-Publishing wird hart deaktiviert (Passiv-Garantie).
#
# Aufruf:  sudo ./install.sh [--non-interactive] [--dry-run] [--help]
#
# Optionen:
#   --non-interactive  Alle Rückfragen mit Default beantworten
#                      (IATA_CODE sollte dann als Env-Variable gesetzt sein)
#   --dry-run          Nur zeigen, was passieren würde (keine Änderung)
#
# Env-Variablen (überspringen Rückfragen / erlauben Unattended-Betrieb):
#   OBSERVER_NAME  IATA_CODE  FREQ_MHZ  SF  BW  CR
#   SITE_NAME      SITE_REGION
#   XIAO_PORT      WEB_PORT   INSTALL_DIR  SERVICE_USER
#   OWNER  EMAIL
#   EXPORT_PUSH=yes|no  EXPORT_METHOD=sftp|rsync  EXPORT_HOST  EXPORT_PORT
#   EXPORT_USER  EXPORT_PATH  EXPORT_PWFILE
#   FEED_ANALYZER_EU=yes|no  FEED_MAPPER=yes|no  FEED_LETSMESH_EU=yes|no
#   FEED_WAEV=yes|no         FEED_CUSTOM=yes|no  CUSTOM_HOST  CUSTOM_PORT
#
# Idempotent: erneuter Aufruf aktualisiert die Dateien und startet die
# Services neu; config.yaml und Daten bleiben unangetastet. Für Updates
# zuerst im Repo-Checkout 'git pull' ausführen, dann install.sh erneut.
# =====================================================================
set -Eeuo pipefail
trap 'err "Abbruch: Fehler in Zeile $LINENO"' ERR

readonly VERSION="0.1.0"
readonly OPENHOP_REPO="https://github.com/openhop-dev/openhop_repeater.git"
readonly OPENHOP_DIR="/opt/openhop_repeater"
readonly OPENHOP_CONFIG_DIR="/etc/openhop_repeater"

# ---------------- globals (per Env override) ----------------
DRY_RUN=0
NONINTERACTIVE=0
OBSERVER_NAME="${OBSERVER_NAME:-}"
IATA_CODE="${IATA_CODE:-}"
FREQ_MHZ="${FREQ_MHZ:-869.618}"       # EU/UK-Narrow: 869.618 MHz
RADIO_SF="${SF:-8}"
RADIO_BW="${BW:-62500}"
RADIO_CR="${CR:-8}"
XIAO_PORT="${XIAO_PORT:-}"
WEB_PORT="${WEB_PORT:-8081}"
SITE_NAME="${SITE_NAME:-}"
SITE_REGION="${SITE_REGION:-}"
INSTALL_DIR="${INSTALL_DIR:-/opt/meshcore-monitor}"
SERVICE_USER="${SERVICE_USER:-meshmon}"
OWNER="${OWNER:-}"
EMAIL="${EMAIL:-}"
EXPORT_PUSH="${EXPORT_PUSH:-}"
EXPORT_METHOD="${EXPORT_METHOD:-}"
EXPORT_HOST="${EXPORT_HOST:-}"
EXPORT_PORT="${EXPORT_PORT:-}"
EXPORT_USER="${EXPORT_USER:-}"
EXPORT_PATH="${EXPORT_PATH:-}"
EXPORT_PWFILE="${EXPORT_PWFILE:-}"
FEED_ANALYZER_EU="${FEED_ANALYZER_EU:-}"
FEED_MAPPER="${FEED_MAPPER:-}"
FEED_LETSMESH_EU="${FEED_LETSMESH_EU:-}"
FEED_WAEV="${FEED_WAEV:-}"
FEED_CUSTOM="${FEED_CUSTOM:-}"
CUSTOM_HOST="${CUSTOM_HOST:-}"
CUSTOM_PORT="${CUSTOM_PORT:-443}"

OPENHOP_MODE=""         # fresh | adopt
OH_PY=""                # venv-python von Open_Hop (für den Config-Patch)
XIAO_DETECTED=""
SRC_DIR=""

# ---------------- Ausgabe-Helfer ----------------
if [ -t 1 ]; then
    C_G=$'\033[32m'; C_Y=$'\033[33m'; C_R=$'\033[31m'; C_B=$'\033[1m'; C_0=$'\033[0m'
else
    C_G=""; C_Y=""; C_R=""; C_B=""; C_0=""
fi
log()  { printf '%s\n' "$*"; }
ok()   { printf '%s✓%s %s\n' "$C_G" "$C_0" "$*"; }
warn() { printf '%s!%s %s\n' "$C_Y" "$C_0" "$*"; }
err()  { printf '%s✗%s %s\n' "$C_R" "$C_0" "$*" >&2; }
die()  { err "$*"; exit 1; }
section() { printf '\n── %s%s%s\n' "$C_B" "$*" "$C_0"; }

run() {
    if [ "$DRY_RUN" = 1 ]; then
        printf '%s[dry-run]%s %s\n' "$C_B" "$C_0" "$*"
    else
        "$@"
    fi
}

# ---------------- Rückfragen ----------------
# portable, injection-sichere dynamische Zuweisung (bash 3.2+):
# Here-String (KEIN Pipe — Pipes liefen in Subshells und verworfen
# die Zuweisung!), read weist den Wert der benannten Variable zu.
# Aufruf:  set_var NAME "wert"
set_var() { IFS= read -r "$1" <<< "$2" || true; }

ask() {   # ask VAR "Frage" "default"
    local __var="$1" __frage="$2" __default="$3" __val
    if [ "$NONINTERACTIVE" = 1 ]; then
        set_var "$__var" "$__default"
        return
    fi
    printf '%s' "$__frage"
    if [ -n "$__default" ]; then
        printf ' [%s]' "$__default"
    fi
    printf ': '
    IFS= read -r __val || __val=""
    [ -z "$__val" ] && __val="$__default"
    set_var "$__var" "$__val"
}

ask_yn() {  # ask_yn VAR "Frage" j|n  → VAR=yes|no
    local __var="$1" __frage="$2" __default="$3" __val __hint
    [ "$__default" = j ] && __hint="J/n" || __hint="j/N"
    if [ "$NONINTERACTIVE" = 1 ]; then
        if [ "$__default" = j ]; then
            set_var "$__var" yes
        else
            set_var "$__var" no
        fi
        return
    fi
    while true; do
        printf '%s [%s]: ' "$__frage" "$__hint"
        IFS= read -r __val || __val=""
        [ -z "$__val" ] && __val="$__default"
        case "$__val" in
            j|J|ja|y|Y|yes) set_var "$__var" yes; return ;;
            n|N|nein|no)    set_var "$__var" no;  return ;;
            *) err "Bitte j oder n eingeben." ;;
        esac
    done
}

feeds_summary() {
    local s=""
    [ "$FEED_ANALYZER_EU" = yes ] && s="$s analyzer-eu"
    [ "$FEED_MAPPER" = yes ] && s="$s meshmapper"
    [ "$FEED_LETSMESH_EU" = yes ] && s="$s letsmesh-eu"
    [ "$FEED_WAEV" = yes ] && s="$s waev"
    [ "$FEED_CUSTOM" = yes ] && s="$s custom($CUSTOM_HOST)"
    if [ -z "$s" ]; then
        printf '%s' "keine (nur lokaler Feed)"
    else
        printf '%s' "${s# }"
    fi
}

# ---------------- Vorflight ----------------
preflight() {
    section "System-Check"

    if [ "$(id -u)" != 0 ] && [ "$DRY_RUN" != 1 ]; then
        die "Bitte als root/sudo ausführen: sudo ./install.sh"
    fi
    [ "$(id -u)" = 0 ] || warn "Dry-run ohne root — echte Installation bräuchte root."

    if [ "$(uname -s)" != "Linux" ]; then
        if [ "$DRY_RUN" = 1 ]; then
            warn "Kein Linux — Dry-run fährt fort (nur zum Testen der Fragen)."
        else
            die "Installierung nur auf Linux (Debian/Raspbian/DietPi/Proxmox-LXC)."
        fi
    fi

    if [ -r /etc/os-release ]; then
        # NICHT sourcen: os-release definiert u. a. VERSION, was mit
        # globalen Variablen kollidieren kann (readonly-Falle).
        local osname
        osname="$(sed -n 's/^PRETTY_NAME=//p' /etc/os-release | head -1 | tr -d '"')"
        log "OS: ${osname:-unbekannt}"
    fi
    if [ -f /etc/dietpi-release ]; then
        log "DietPi erkannt — wird unterstützt (apt-Basis)."
    fi
    log "Architektur: $(uname -m)"

    if ! curl -fsS --max-time 10 -o /dev/null https://api.github.com 2>/dev/null; then
        warn "Keine Verbindung zu api.github.com — Open_Hop-Bezug ggf. manuell."
    fi

    local missing=()
    local t
    for t in git curl tar python3; do
        command -v "$t" >/dev/null 2>&1 || missing+=("$t")
    done
    if [ ${#missing[@]} -gt 0 ]; then
        log "Fehlende Tools (werden installiert): ${missing[*]}"
    fi

    SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    local p
    for p in meshcore_monitor seed requirements.txt deploy/systemd doctor.sh; do
        [ -e "$SRC_DIR/$p" ] || die "Repo-Inhalt fehlt: $SRC_DIR/$p — Installer aus dem komplette-Checkout starten."
    done
    ok "Repo-Checkout: $SRC_DIR"
}

# ---------------- Rückfragen ----------------
detect_xiao() {
    # beide Globs können dasselbe Gerät treffen → Dedup über realpath;
    # Treffer als ZEILEN separiert führen (nicht leeren-getrennt)
    local d real
    local found="" reals=""
    for d in /dev/serial/by-id/usb-Seeed*nRF52840* /dev/serial/by-id/*nRF52840*if00; do
        [ -e "$d" ] || continue
        real="$(readlink -f "$d" 2>/dev/null || echo "$d")"
        if [ -n "$reals" ] && printf '%s\n' "$reals" | grep -Fxq -- "$real"; then
            continue
        fi
        if [ -n "$reals" ]; then reals="$reals"$'\n'; fi
        reals="${reals}${real}"
        if [ -n "$found" ]; then found="$found"$'\n'; fi
        found="${found}${real}|${d}"
    done
    [ -n "$found" ] || return 0
    local count
    count="$(printf '%s\n' "$found" | grep -c .)"
    if [ "$count" = 1 ]; then
        XIAO_DETECTED="$(printf '%s\n' "$found" | sed 's/^.*|//')"
    else
        log "Mehrere KISS-Modems gefunden:"
        local i=1 line
        while IFS= read -r line; do
            printf '  %d) %s\n' "$i" "${line#*|}"; i=$((i+1))
        done <<< "$found"
        local wahl
        ask wahl "Nummer" 1
        case "$wahl" in ''|*[!0-9]*) wahl=1 ;; esac
        { [ "$wahl" -ge 1 ] && [ "$wahl" -le "$count" ]; } || wahl=1
        XIAO_DETECTED="$(printf '%s\n' "$found" | sed -n "${wahl}p" | sed 's/^.*|//')"
    fi
}

collect_answers() {
    section "Observer-Angaben"

    if [ -z "$OBSERVER_NAME" ]; then
        ask OBSERVER_NAME "Observer-Name (z. B. DB0HHS)" \
            "$(hostname -s 2>/dev/null | tr '[:lower:]' '[:upper:]' | tr '-' '_' || echo MESH-OBS)"
    fi
    [ -n "$OBSERVER_NAME" ] || die "Observer-Name darf nicht leer sein."

    while true; do
        ask IATA_CODE "IATA-/Regions-Code (3 Zeichen, z. B. FKB)" "${IATA_CODE:-FKB}"
        IATA_CODE="$(printf '%s' "$IATA_CODE" | tr '[:lower:]' '[:upper:]')"
        if [[ "$IATA_CODE" =~ ^[A-Z0-9]{3}$ ]]; then
            break
        fi
        err "Muss genau 3 Buchstaben/Ziffern sein."
    done

    if [ -z "$SITE_NAME" ]; then
        ask SITE_NAME "Anzeigename für Dashboard/Export (z. B. Schule/Verein/Gruppe)" "$OBSERVER_NAME"
    fi
    if [ -z "$SITE_REGION" ]; then
        ask SITE_REGION "Regions-Anzeige (optional, z. B. 'Netz Karlsruhe')" ""
    fi

    ask FREQ_MHZ "Frequenz in MHz (EU/UK-Narrow: 869.618)" "$FREQ_MHZ"
    awk "BEGIN{exit !($FREQ_MHZ > 400 && $FREQ_MHZ < 1000)}" \
        || die "Frequenz $FREQ_MHZ MHz unplausibel (erwartet 400–1000)."

    ask RADIO_SF "Spreading Factor (Standard 8)" "$RADIO_SF"
    ask RADIO_BW "Bandwidth in Hz (Standard 62500)" "$RADIO_BW"
    ask RADIO_CR "Coding Rate (Standard 8 = 4/5)" "$RADIO_CR"

    section "KISS-Modem (XIAO nRF52840 + SX1262)"
    detect_xiao
    if [ -z "$XIAO_PORT" ]; then
        if [ -n "$XIAO_DETECTED" ]; then
            ask XIAO_PORT "Serielles Gerät" "$XIAO_DETECTED"
        else
            warn "Kein XIAO unter /dev/serial/by-id gefunden."
            warn "Installation fährt fort; XIAO danach anstecken — doctor.sh prüft dann."
            XIAO_PORT="/dev/ttyACM0"
        fi
    fi
    ok "KISS-Modem: $XIAO_PORT"

    section "Öffentliche Analysen-Feeds (optional, aber empfohlen)"
    log "Der Observer meldet Traffic-Metadaten an offene Community-Analysen;"
    log "dort entstehen Karten, Pfad-Gesundheit und Coverage für alle."
    log "Er sendet dabei nie Funk — nur WebSocket/TCP ins Internet."
    log "Details und Privacy-Abwägung: docs/observer-feed.md"
    if [ -z "$FEED_ANALYZER_EU" ]; then
        ask_yn FEED_ANALYZER_EU "meshcore-analyzer.eu (EU-Standard) einrichten?" j
    fi
    if [ "$FEED_ANALYZER_EU" = yes ]; then log "  → mqtt.meshcore-analyzer.eu"; fi
    if [ -z "$FEED_MAPPER" ]; then
        ask_yn FEED_MAPPER "MeshMapper (mqtt.meshmapper.net) einrichten?" n
    fi
    if [ -z "$FEED_LETSMESH_EU" ]; then
        ask_yn FEED_LETSMESH_EU "LetsMesh EU (mqtt-eu-v1.letsmesh.net, nur EU) einrichten?" n
    fi
    if [ -z "$FEED_WAEV" ]; then
        ask_yn FEED_WAEV "waev (mqtt.waev.app) einrichten?" n
    fi
    if [ -z "$FEED_CUSTOM" ]; then
        ask_yn FEED_CUSTOM "Eigenen MQTT-Broker eintragen?" n
    fi
    if [ "$FEED_CUSTOM" = yes ]; then
        ask CUSTOM_HOST "Broker-Host" ""
        [ -n "$CUSTOM_HOST" ] || die "Custom-Broker braucht einen Host."
        ask CUSTOM_PORT "Broker-Port (TLS/WebSockets: 443)" "$CUSTOM_PORT"
    fi

    section "Kontakt (optional, für Missbrauchsmeldungen der Plattformen)"
    if [ -z "$OWNER" ]; then
        ask OWNER "owner (z. B. Rufzeichen)" ""
    fi
    if [ -z "$EMAIL" ]; then
        ask EMAIL "email (z. B. kontakt@example.org)" ""
    fi
    if [ -z "$EMAIL" ]; then
        warn "Ohne email-Adresse können Plattformen Missbrauchsmeldungen nicht zustellen."
    fi

    section "Öffentlicher Export-Push (optional)"
    log "Der Weißlisten-Snapshot (nur Aggregate) kann alle 15 Min an eine"
    log "öffentliche Seite gepusht werden — Webspace, eigener Server, …"
    if [ -z "$EXPORT_PUSH" ]; then
        ask_yn EXPORT_PUSH "Export-Ziel jetzt einrichten?" n
    fi
    if [ "$EXPORT_PUSH" = yes ]; then
        if [ -z "$EXPORT_METHOD" ]; then
            ask EXPORT_METHOD "Methode (sftp oder rsync)" "sftp"
        fi
        if [ -z "$EXPORT_HOST" ]; then ask EXPORT_HOST "Ziel-Host" ""; fi
        if [ -z "$EXPORT_PORT" ]; then ask EXPORT_PORT "Ziel-Port" "22"; fi
        if [ -z "$EXPORT_USER" ]; then ask EXPORT_USER "Ziel-Benutzer" ""; fi
        if [ -z "$EXPORT_PATH" ]; then
            # Default: eigener Unterordner pro Standort (aus dem Observer-
            # Namen abgeleitet, URL-sicher) — muss am Ziel vorher existieren
            local obs_folder
            obs_folder="$(printf '%s' "$OBSERVER_NAME" | tr '[:lower:]' '[:upper:]' \
                          | tr -c 'A-Z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
            ask EXPORT_PATH "Ziel-Pfad (eigener Unterordner je Standort; muss am Ziel existieren)" "/$obs_folder"
        fi
        if [ "$EXPORT_METHOD" = sftp ] && [ -z "$EXPORT_PWFILE" ]; then
            ask EXPORT_PWFILE "Passwort-Datei (chmod 600, außerhalb des Repos)" \
                "/etc/meshcore-monitor/sftp.pass"
        fi
        if [ "$EXPORT_METHOD" = sftp ] && [ ! -f "$EXPORT_PWFILE" ]; then
            warn "Passwort-Datei $EXPORT_PWFILE existiert noch — vor dem ersten Push anlegen:"
            warn "  sudo mkdir -p \$(dirname $EXPORT_PWFILE) && sudo tee $EXPORT_PWFILE && sudo chmod 600 $_"
        fi
        if [ -z "$EXPORT_HOST" ] || [ -z "$EXPORT_USER" ]; then
            warn "Ziel-Host/-Benutzer unvollständig — der erste Push wird sonst fehlschlagen (config export.target)."
        fi
    fi

    section "Monitor-App"
    ask WEB_PORT "Web-Dashboard-Port" "$WEB_PORT"
    [[ "$WEB_PORT" =~ ^[0-9]{2,5}$ ]] || die "Ungültiger Port: $WEB_PORT"
    ask INSTALL_DIR "Installationsverzeichnis" "$INSTALL_DIR"
    ask SERVICE_USER "Service-Benutzer (unprivilegiert)" "$SERVICE_USER"

    log ""
    printf '%sZusammenfassung:%s\n' "$C_B" "$C_0"
    log "  Observer:  $OBSERVER_NAME (IATA $IATA_CODE)"
    log "  Branding:  ${SITE_NAME}${SITE_REGION:+ · $SITE_REGION}"
    log "  Funk:      ${FREQ_MHZ} MHz, SF$RADIO_SF, BW$RADIO_BW, CR$RADIO_CR — $XIAO_PORT"
    log "  Feeds:     $(feeds_summary)"
    if [ "$EXPORT_PUSH" = yes ]; then
        log "  Export:    $EXPORT_METHOD → $EXPORT_USER@$EXPORT_HOST:$EXPORT_PATH"
    else
        log "  Export:    nur lokal (kein Push)"
    fi
    log "  Monitor:   $INSTALL_DIR (User $SERVICE_USER, Web-Port $WEB_PORT)"

    if [ "$DRY_RUN" = 1 ]; then
        log ""
        warn "Dry-run: Es wird jetzt der komplette Ablauf als Plan angezeigt — ohne Änderungen."
        log ""
    else
        local go
        ask_yn go "Installierung starten?" j
        [ "$go" = yes ] || die "Abgebrochen."
    fi
}

# ---------------- Systempakete + MQTT-Broker ----------------
install_packages() {
    section "Systempakete"
    run apt-get update -qq
    # shellcheck disable=SC2086
    run env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates curl git python3 python3-venv mosquitto mosquitto-clients rsync openssh-client
    ok "Pakete installiert"
}

setup_mosquitto() {
    section "MQTT-Broker (lokal)"
    if [ "$DRY_RUN" != 1 ]; then
        mkdir -p /etc/mosquitto/conf.d
        cat > /etc/mosquitto/conf.d/99-meshcore-monitor.conf <<'EOF'
# Meshcore_Monitor: lokaler Observer-Feed, ausschließlich localhost.
listener 1883 127.0.0.1
allow_anonymous true
EOF
    fi
    run systemctl enable --now mosquitto
    if [ "$DRY_RUN" != 1 ]; then
        systemctl restart mosquitto || true
        sleep 1
        systemctl is-active --quiet mosquitto || die "Mosquitto läuft nicht — journalctl -u mosquitto"
    fi
    ok "Mosquitto lauscht auf 127.0.0.1:1883"
}

# ---------------- Open_Hop ----------------
openhop_detect() {
    section "Open_Hop Repeater"
    if systemctl list-unit-files 2>/dev/null | grep -q '^openhop-repeater\.service' \
        || [ -f "$OPENHOP_CONFIG_DIR/config.yaml" ] \
        || [ -d "$OPENHOP_DIR/venv" ]; then
        OPENHOP_MODE="adopt"
        warn "Vorhandene Open_Hop-Installation erkannt — wird übernommen (kein Neu-Install)."
        if [ -x "$OPENHOP_DIR/venv/bin/python" ]; then
            OH_PY="$OPENHOP_DIR/venv/bin/python"
        else
            OH_PY="$(systemctl cat openhop-repeater 2>/dev/null \
                    | sed -n 's/.*ExecStart=\([^ ]*python[^ ]*\).*/\1/p' | head -1 || true)"
            [ -n "$OH_PY" ] && [ -x "$OH_PY" ] || die "Open_Hop vorhanden, aber venv-python nicht auffindbar."
        fi
    else
        OPENHOP_MODE="fresh"
        log "Keine Installation gefunden — frische Installation (neuester Release-Tag)."
    fi
    ok "Modus: $OPENHOP_MODE"
    # Gesundheits-Gate: ist das Modul importierbar? (fängt unvollständige
    # Installationen — venv da, Modul/Paket fehlt) — mit Auto-Repair
    if [ -n "$OH_PY" ] && [ "$DRY_RUN" != 1 ]; then
        openhop_health_check ""
    fi
}

# openhop_health_check [tag] — prüft 'import repeater.main' und repairing
# bei Bedarf automatisch: Baum aus git wiederherstellen + deterministisch
# aus dem Quellbaum neu bauen (Version gepinnt) + installieren.
# WP3-Gründe: (1) manage.sh übergibt bei lokalem Checkout nur den nackten
# Paketnamen an pip (Quelle verworfen) → falsches/leeres Paket;
# (2) der Klon kann unvollständig im Arbeitsbaum landen (Datei-Löschungen
# nach dem Clone, beim DietPi-Test beobachtet).
openhop_health_check() {
    [ -n "$OH_PY" ] && [ "$DRY_RUN" != 1 ] || return 0
    local tag="${1:-}"

    if "$OH_PY" -c "import repeater.main" 2>/dev/null; then
        ok "Open_Hop-Modul importierbar (repeater.main)"
        return 0
    fi

    warn "repeater-Modul nicht importierbar — versuche automatische Reparatur …"

    if [ ! -d "$OPENHOP_DIR/.git" ] || [ ! -f "$OPENHOP_DIR/pyproject.toml" ]; then
        warn "Kein Open_Hop-Quellbaum unter $OPENHOP_DIR — manuell reparieren:"
        warn "  git clone --branch <tag> $OPENHOP_REPO $OPENHOP_DIR && cd $OPENHOP_DIR && ./manage.sh install"
        return 1
    fi

    # 1) Arbeitsbaum wiederherstellen (gelöschte Dateien aus HEAD)
    git -C "$OPENHOP_DIR" restore . 2>/dev/null || true

    # 2) Deterministisch aus dem Baum bauen (Version gepinnt, falls Tag bekannt)
    local whl_dir="/tmp/meshmon-oh-wheel"
    rm -rf "$whl_dir"; mkdir -p "$whl_dir"
    local build_ok=0
    if [ -n "$tag" ]; then
        ( cd "$OPENHOP_DIR" && SETUPTOOLS_SCM_PRETEND_VERSION="$tag" \
            "$OH_PY" -m pip wheel --no-deps -w "$whl_dir" ".[hardware]" ) >/dev/null 2>&1 && build_ok=1
    else
        ( cd "$OPENHOP_DIR" && "$OH_PY" -m pip wheel --no-deps -w "$whl_dir" ".[hardware]" ) >/dev/null 2>&1 && build_ok=1
    fi

    # 3) Wheel-INHALT verifizieren, dann installieren
    if [ "$build_ok" = 1 ]; then
        local whl
        whl="$(ls "$whl_dir"/openhop_repeater-*.whl 2>/dev/null | head -1)"
        if [ -n "$whl" ] && "$OH_PY" -m zipfile -l "$whl" 2>/dev/null | grep -q "repeater/main.py"; then
            "$OH_PY" -m pip install --force-reinstall --no-deps "$whl" >/dev/null 2>&1
            if "$OH_PY" -c "import repeater.main" 2>/dev/null; then
                ok "Reparatur erfolgreich (neu gebaut aus $OPENHOP_DIR)"
                return 0
            fi
        else
            warn "Wheel ohne repeater/main.py — Build aus unvollständigem Baum?"
        fi
    else
        warn "Wheel-Build fehlgeschlagen (Build-Tools? Netz?)."
    fi

    warn "Auto-Reparatur fehlgeschlagen. Manuell:"
    warn "  git -C $OPENHOP_DIR restore ."
    warn "  cd $OPENHOP_DIR && SETUPTOOLS_SCM_PRETEND_VERSION=<tag> \\"
    warn "    $OH_PY -m pip wheel --no-deps -w /tmp/oh '.[hardware]'"
    warn "  $OH_PY -m pip install --force-reinstall --no-deps /tmp/oh/openhop_repeater-*.whl"
    return 1
}

latest_openhop_tag() {
    local tag=""
    tag="$(curl -fsS --max-time 15 https://api.github.com/repos/openhop-dev/openhop_repeater/releases/latest 2>/dev/null \
          | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -1)" || true
    if [ -z "$tag" ]; then
        warn "GitHub-API nicht erreichbar — Fallback: neuester git-Tag."
        tag="$(git ls-remote --tags --sort=-v:refname "$OPENHOP_REPO" 2>/dev/null \
               | sed -n 's@.*refs/tags/\(v\?[0-9][^^^]*\)$@\1@p' | head -1)" || true
    fi
    [ -n "$tag" ] || die "Kein Open_Hop-Release-Tag ermittelbar — Internet prüfen."
    printf '%s' "$tag"
}

openhop_fresh_install() {
    local tag
    tag="$(latest_openhop_tag)"
    ok "Neuester Release-Tag: $tag"

    if [ -e "$OPENHOP_DIR" ] && [ ! -d "$OPENHOP_DIR" ]; then
        die "$OPENHOP_DIR existiert als Datei — Zustand manuell prüfen."
    fi

    run git clone --depth 1 --branch "$tag" "$OPENHOP_REPO" "$OPENHOP_DIR"

    # Pre-Seed: manage.sh fragt bei fehlendem SPI per whiptail interaktiv
    # nach — für KISS-Modems (USB, kein SPI) unpassend und im
    # Unattended-Betrieb blockierend. Deshalb config.yaml mit dem
    # ch341-Platzhalter anlegen, BEVOR manage.sh läuft (dessen SPI-Check
    # wird dann übersprungen). Der echte Wert (kiss) folgt im Config-Patch.
    run mkdir -p "$OPENHOP_CONFIG_DIR"
    if [ "$DRY_RUN" != 1 ]; then
        if grep -q '^radio_type:' "$OPENHOP_DIR/config.yaml.example"; then
            sed 's/^radio_type:.*/radio_type: sx1262_ch341  # Pre-Seed für manage.sh-SPI-Check/' \
                "$OPENHOP_DIR/config.yaml.example" > "$OPENHOP_CONFIG_DIR/config.yaml"
        else
            cp "$OPENHOP_DIR/config.yaml.example" "$OPENHOP_CONFIG_DIR/config.yaml"
            printf 'radio_type: sx1262_ch341  # Pre-Seed für manage.sh-SPI-Check\n' \
                >> "$OPENHOP_CONFIG_DIR/config.yaml"
        fi
    fi

    log "Offizielles manage.sh installieren (Still-Modus) …"
    if [ "$DRY_RUN" != 1 ]; then
        ( cd "$OPENHOP_DIR" && SILENT=1 ./manage.sh install ) \
            || warn "manage.sh meldete Fehler — Installation ggf. unvollständig (Service-Start ohne Modem?). Wir prüfen und reparieren gleich."
        OH_PY="$OPENHOP_DIR/venv/bin/python"
        [ -x "$OH_PY" ] || die "Open_Hop-venv nach Installation nicht auffindbar: $OH_PY"
        # Verifikation + Auto-Repair (WP3: manage.sh-Pip-Schritt unzuverlässig,
        # Klon-Bäume können unvollständig werden)
        openhop_health_check "$tag"
    fi
    ok "Open_Hop installiert ($tag)"
}

openhop_patch_config() {
    section "Open_Hop konfigurieren (Monitor-Modus, KISS, Feeds)"
    local cfg="$OPENHOP_CONFIG_DIR/config.yaml"
    local freq_hz
    freq_hz="$(awk "BEGIN{printf \"%.1f\", $FREQ_MHZ * 1000000}")"

    local feeds=""
    [ "$FEED_ANALYZER_EU" = yes ] && feeds="$feeds analyzer-eu"
    [ "$FEED_MAPPER" = yes ] && feeds="$feeds meshmapper"
    [ "$FEED_LETSMESH_EU" = yes ] && feeds="$feeds letsmesh-eu"
    [ "$FEED_WAEV" = yes ] && feeds="$feeds waev"
    [ "$FEED_CUSTOM" = yes ] && feeds="$feeds custom"

    if [ "$DRY_RUN" = 1 ]; then
        run env OH_CONFIG="$cfg" XIAO_PORT="$XIAO_PORT" FREQ_HZ="$freq_hz" \
            OBS_NAME="$OBSERVER_NAME" IATA="$IATA_CODE" FEEDS="${feeds# }" \
            "$OH_PY" /tmp/meshmon-patch-openhop.py
        ok "Config-Patch würde $cfg setzen (Monitor-Modus, KISS $XIAO_PORT, Feeds: ${feeds# })"
        return 0
    fi

    cat > /tmp/meshmon-patch-openhop.py <<'PYEOF'
"""Patcht die Open_Hop-Config für den passiven Observer-Betrieb.

Idempotent (Upsert per Broker-Name), sichert die Config vorher und
validiert nachher (Re-Parse + Asserts). Parameter via Umgebungsvariablen.
"""
import os
import shutil
import sys
import time

import yaml

P = os.environ["OH_CONFIG"]
backup = f"{P}.backup-meshmon-{time.strftime('%Y%m%d-%H%M%S')}"
shutil.copy(P, backup)

d = yaml.safe_load(open(P, encoding="utf-8")) or {}

# --- Funk: KISS-Modem über USB (XIAO), Monitor-Modus (kein TX!) ---
d["radio_type"] = "kiss"
d["kiss"] = {"port": os.environ["XIAO_PORT"], "baud_rate": 115200}
d.setdefault("radio", {}).update({
    "frequency": float(os.environ["FREQ_HZ"]),
    "bandwidth": int(os.environ["BW"]),
    "spreading_factor": int(os.environ["SF"]),
    "coding_rate": int(os.environ["CR"]),
    "preamble_length": 32,
    "implicit_header": False,
    "tx_power": 14,
})
rep = d.setdefault("repeater", {})
rep["mode"] = "monitor"
rep["node_name"] = os.environ["OBS_NAME"]
rep["send_advert_interval_hours"] = 0

# --- MQTT: lokaler Feed + gewählte öffentliche Analysen ---
mb = d.setdefault("mqtt_brokers", {})
mb["iata_code"] = os.environ["IATA"]
if os.environ.get("OWNER"):
    mb["owner"] = os.environ["OWNER"]
if os.environ.get("EMAIL"):
    mb["email"] = os.environ["EMAIL"]
# PASSIV-GARANTIE: Neighbor-Publishing würde Discovery-Broadcasts (= Funk)
# auslösen. Hart deaktiviert, unabhängig von der Feed-Auswahl.
nb = mb.setdefault("neighbors", {})
nb["enabled"] = False

brokers = mb.setdefault("brokers", [])


def upsert(entry):
    for i, b in enumerate(brokers):
        if isinstance(b, dict) and b.get("name") == entry["name"]:
            brokers[i] = entry
            return
    brokers.append(entry)


def wss_entry(name, host, fmt, retain_status, jwt=True):
    e = {
        "name": name,
        "enabled": True,
        "host": host,
        "port": 443,
        "transport": "websockets",
        "format": fmt,
        "retain_status": retain_status,
        "tls": {"enabled": True, "insecure": False},
    }
    if jwt:
        e["audience"] = host
        e["use_jwt_auth"] = True
    return e


# lokaler Feed (Meshcore_Monitor-Ingest liest von hier)
upsert({
    "name": "local-pi",
    "enabled": True,
    "host": "127.0.0.1",
    "port": 1883,
    "transport": "tcp",
    "format": "meshcoretomqtt",
    "retain_status": True,
    "tls": {"enabled": False},
})

# öffentliche Feeds (explizite Einträge — deterministisch, EU-only)
FEEDS = {
    "analyzer-eu": ("mqtt.meshcore-analyzer.eu", "meshcoretomqtt", True),
    "meshmapper": ("mqtt.meshmapper.net", "letsmesh", False),
    "letsmesh-eu": ("mqtt-eu-v1.letsmesh.net", "letsmesh", False),
    "waev": ("mqtt.waev.app", "waev", True),
}
wanted = os.environ.get("FEEDS", "").split()
for name in wanted:
    if name in FEEDS:
        host, fmt, retain = FEEDS[name]
        upsert(wss_entry(name, host, fmt, retain))
    elif name == "custom":
        upsert(wss_entry("custom", os.environ["CUSTOM_HOST"],
                         "meshcoretomqtt", True,
                         jwt=os.environ.get("CUSTOM_JWT", "yes") == "yes"))
    else:
        sys.exit(f"Unbekannter Feed: {name}")

# custom-Eintrag entfernen, wenn beim erneuten Lauf nicht mehr gewünscht
if "custom" not in wanted:
    mb["brokers"] = [b for b in brokers
                     if not (isinstance(b, dict) and b.get("name") == "custom")]

# --- Validierung: Re-Parse + inhaltliche Asserts ---
tmp = P + ".tmp"
with open(tmp, "w", encoding="utf-8") as fh:
    yaml.safe_dump(d, fh, sort_keys=False, allow_unicode=True,
                   default_flow_style=False, width=100)
check = yaml.safe_load(open(tmp, encoding="utf-8"))
assert check["radio_type"] == "kiss"
assert check["kiss"]["port"] == os.environ["XIAO_PORT"]
assert check["repeater"]["mode"] == "monitor"
assert check["mqtt_brokers"]["neighbors"]["enabled"] is False
names = [b["name"] for b in check["mqtt_brokers"]["brokers"]]
assert "local-pi" in names, names
for w in wanted:
    assert w in names, f"Feed fehlt: {w}"
assert 400e6 < check["radio"]["frequency"] < 1000e6

os.replace(tmp, P)
print(f"Config gepatcht (Backup: {backup})")
print(f"Broker: {names}")
PYEOF

    [ -n "$OH_PY" ] && [ -x "$OH_PY" ] || die "Kein Open_Hop-venv-python für den Config-Patch."
    run env OH_CONFIG="$cfg" \
        XIAO_PORT="$XIAO_PORT" \
        FREQ_HZ="$freq_hz" \
        BW="$RADIO_BW" SF="$RADIO_SF" CR="$RADIO_CR" \
        OBS_NAME="$OBSERVER_NAME" IATA="$IATA_CODE" \
        OWNER="$OWNER" EMAIL="$EMAIL" \
        FEEDS="${feeds# }" \
        CUSTOM_HOST="$CUSTOM_HOST" CUSTOM_JWT=yes \
        "$OH_PY" /tmp/meshmon-patch-openhop.py
    ok "Open_Hop-Config gepatcht"
}

openhop_start() {
    section "Open_Hop starten"
    run systemctl restart openhop-repeater
    if [ "$DRY_RUN" != 1 ]; then
        sleep 8
        if systemctl is-active --quiet openhop-repeater; then
            ok "openhop-repeater läuft"
            journalctl -u openhop-repeater --since "-30 sec" --no-pager -o cat 2>/dev/null \
                | grep -E "Added broker|Initialized with" | head -5 || true
        else
            warn "openhop-repeater läuft NICHT — letzte Logs:"
            journalctl -u openhop-repeater -n 15 --no-pager -o cat || true
            warn "XIAO angesteckt? Prüfen mit: journalctl -u openhop-repeater -f"
        fi
    fi
}

# ---------------- Meshcore_Monitor ----------------
monitor_install() {
    section "Meshcore_Monitor installieren"

    if ! id "$SERVICE_USER" >/dev/null 2>&1; then
        run useradd --system --home "$INSTALL_DIR" --shell /usr/sbin/nologin "$SERVICE_USER"
        ok "Benutzer $SERVICE_USER angelegt"
    else
        ok "Benutzer $SERVICE_USER vorhanden"
    fi

    run mkdir -p "$INSTALL_DIR"

    # Dateien ins Installationsverzeichnis (bestehende config.yaml, data/
    # und export/ bleiben erhalten → erneuter Aufruf = Update-Pfad)
    if [ "$DRY_RUN" != 1 ]; then
        tar -C "$SRC_DIR" -cf - \
            --exclude='./venv' --exclude='./data' --exclude='./export' \
            --exclude='./config.yaml' --exclude='__pycache__' --exclude='./.git' \
            . | tar -C "$INSTALL_DIR" -xf -
        ok "Dateien kopiert"
    else
        run "tar -C $SRC_DIR (ohne venv/data/export/config.yaml/.git) → $INSTALL_DIR"
    fi

    if [ ! -x "$INSTALL_DIR/venv/bin/python" ]; then
        run python3 -m venv "$INSTALL_DIR/venv"
    fi
    run "$INSTALL_DIR/venv/bin/pip" install -q -r "$INSTALL_DIR/requirements.txt"
    ok "Python-Umgebung bereit"

    # config.yaml nur anlegen, wenn nicht vorhanden (Idempotenz)
    if [ "$DRY_RUN" != 1 ] && [ ! -f "$INSTALL_DIR/config.yaml" ]; then
        # Export-Ziel-Block (leer = nur lokaler Snapshot)
        local target_block="    method: none"
        if [ "$EXPORT_PUSH" = yes ]; then
            target_block="    method: $EXPORT_METHOD
    host: $EXPORT_HOST
    port: $EXPORT_PORT
    user: $EXPORT_USER
    path: $EXPORT_PATH"
            if [ "$EXPORT_METHOD" = sftp ]; then
                target_block="$target_block
    password_file: $EXPORT_PWFILE"
            fi
        fi
        cat > "$INSTALL_DIR/config.yaml" <<EOF
# Meshcore_Monitor — erzeugt von install.sh am $(date '+%Y-%m-%d %H:%M')
# Anpassen ist jederzeit möglich; private Kanal-Keys GEHEIM halten
# (config.yaml gehört nie in ein Git-Repo).

mqtt:
  host: 127.0.0.1
  port: 1883
  topics:
    - meshcore/$IATA_CODE/+/packets
    - meshcore/$IATA_CODE/+/status

database:
  path: data/monitor.db
  retention_days: 90

channels:
  # Bekannte Kanalnamen (Hashtag-Kanäle) — z. B. eure Regions-Kanäle:
  known: []
    # - "#dein-region"
  # Private Kanäle mit statischem Key (GEHEIMNIS — nie committen):
  static: {}
    # DEIN-KANAL: "<hex, 16 oder 32 Byte>"

regions:
  # Eigene Regions-Namen ergänzen (kleingeschrieben), z. B. de-bw-ka

features:
  catalog_path: seed/channels-unique.json

site:
  name: "$SITE_NAME"
  observer: "$OBSERVER_NAME"
  region: "$SITE_REGION"

web:
  host: 0.0.0.0
  port: $WEB_PORT

export:
  # Whitelist-Export: nur Aggregate + Advert-Knoteninfos (keine Inhalte,
  # keine Absendernamen). Ziel & Abschalten: docs/export.md
  # (MQTT-Uplink an Community-Plattformen: docs/observer-feed.md)
  dir: export
  hours: 168
  target:
$target_block
EOF
        ok "config.yaml erzeugt"
    elif [ "$DRY_RUN" != 1 ]; then
        warn "config.yaml existiert bereits — bleibt unverändert (Update-Pfad)."
        # Branding nachreichen, falls in der bestehenden Config noch
        # kein site-Block steht (sonst würde die Antwort ins Leere
        # laufen — wir fragen ja schon nach dem Anzeigenamen)
        if ! grep -q '^site:' "$INSTALL_DIR/config.yaml"; then
            {
                printf '\nsite:\n'
                printf '  name: "%s"\n' "$SITE_NAME"
                printf '  observer: "%s"\n' "$OBSERVER_NAME"
                printf '  region: "%s"\n' "$SITE_REGION"
            } >> "$INSTALL_DIR/config.yaml"
            ok "site-Block (Branding: ${SITE_NAME}) in bestehende config.yaml ergänzt"
        fi
        if [ "$EXPORT_PUSH" = yes ]; then
            log ""
            log "  Push-Ziel manuell in $INSTALL_DIR/config.yaml eintragen:"
            log "    export.target.method: $EXPORT_METHOD"
            if [ "$EXPORT_METHOD" = sftp ]; then
                log "    host: $EXPORT_HOST   user: $EXPORT_USER   path: $EXPORT_PATH"
                log "    password_file: $EXPORT_PWFILE"
            else
                log "    host: $EXPORT_HOST   user: $EXPORT_USER   path: $EXPORT_PATH"
            fi
        fi
    fi

    run mkdir -p "$INSTALL_DIR/data" "$INSTALL_DIR/export"
    run chown -R "$SERVICE_USER:$SERVICE_USER" "$INSTALL_DIR"

    section "systemd-Services"
    local unit
    for unit in meshcore-monitor.service meshcore-monitor-web.service \
                meshcore-monitor-export.service meshcore-monitor-export.timer; do
        if [ "$DRY_RUN" != 1 ]; then
            sed -e "s|@INSTALL_DIR@|$INSTALL_DIR|g" \
                -e "s|@SERVICE_USER@|$SERVICE_USER|g" \
                -e "s|@WEB_PORT@|$WEB_PORT|g" \
                "$SRC_DIR/deploy/systemd/$unit" > "/etc/systemd/system/$unit"
        else
            run "sed-Vorlage deploy/systemd/$unit → /etc/systemd/system/$unit"
        fi
    done
    if [ "$DRY_RUN" != 1 ]; then
        systemctl daemon-reload
        systemctl enable --now meshcore-monitor meshcore-monitor-web \
            meshcore-monitor-export.timer \
            || die "Services konnten nicht gestartet werden — journalctl -u meshcore-monitor"
        ok "Services aktiviert + gestartet"
    else
        run systemctl daemon-reload
        run systemctl enable --now meshcore-monitor meshcore-monitor-web meshcore-monitor-export.timer
    fi
}

# ---------------- Abschluss ----------------
summary() {
    section "Fertig"
    local ip
    ip="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
    [ -z "$ip" ] && ip="<pi-ip>"
    log ""
    log "  Dashboard:   http://${ip}:${WEB_PORT}/"
    log "  Open_Hop:    systemctl status openhop-repeater"
    log "  Monitor:     systemctl status meshcore-monitor meshcore-monitor-web"
    log "  Logs:        journalctl -u meshcore-monitor -f"
    log ""
    log "  Nächste Schritte:"
    log "   1. XIAO-Modem anstecken (falls noch nicht) — doctor.sh prüft"
    log "   2. Kanal-Namen/-Keys in $INSTALL_DIR/config.yaml eintragen"
    log "   3. Prüfen: sudo ./doctor.sh --install-dir $INSTALL_DIR"
    log "   4. Öffentlicher Export-Push: docs/export.md (config: export.target)"
    log ""

    if [ -x "$SRC_DIR/doctor.sh" ] && [ "$DRY_RUN" != 1 ]; then
        log "Starte Abschluss-Check (doctor.sh) …"
        "$SRC_DIR/doctor.sh" --install-dir "$INSTALL_DIR" \
            || warn "doctor.sh meldet Auffälligkeiten (Details oben)."
    fi
}

usage() {
    sed -n '2,33p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

main() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --non-interactive|-y) NONINTERACTIVE=1 ;;
            --dry-run|-n) DRY_RUN=1 ;;
            --help|-h) usage; exit 0 ;;
            *) die "Unbekannte Option: $1 (--help)" ;;
        esac
        shift
    done

    printf '%sMeshcore_Monitor Installer v%s%s\n' "$C_B" "$VERSION" "$C_0"
    preflight
    collect_answers
    install_packages
    setup_mosquitto
    openhop_detect
    if [ "$OPENHOP_MODE" = fresh ]; then
        openhop_fresh_install
    fi
    openhop_patch_config
    openhop_start
    monitor_install
    summary
}

main "$@"
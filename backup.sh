#!/usr/bin/env bash
# pfsense-backup - Automated network device backup tool
# Authors: Andy Kukuc <andy@kukuclabs.net>, Claude (Anthropic) <claude@anthropic.com>

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PFSENSE_BIN="$SCRIPT_DIR/target/release/pfsense-backup"
CYBERPOWER_BIN="$SCRIPT_DIR/target/release/cyberpower-backup"
PFSENSE_CONFIG="${PFSENSE_CONFIG:-$SCRIPT_DIR/firewalls.json}"
CYBERPOWER_CONFIG="${CYBERPOWER_CONFIG:-$SCRIPT_DIR/cyberpower.json}"

MODE="${1:-all}"  # pfsense | ups | all

# Build if binaries are missing or source is newer
if [[ "$MODE" == "all" || "$MODE" == "pfsense" ]]; then
    if [[ ! -f "$PFSENSE_BIN" ]] || [[ "$SCRIPT_DIR/src/main.rs" -nt "$PFSENSE_BIN" ]]; then
        echo "Building pfsense-backup..."
        cargo build --release --manifest-path "$SCRIPT_DIR/Cargo.toml"
    fi
fi

if [[ "$MODE" == "all" || "$MODE" == "ups" ]]; then
    if [[ ! -f "$CYBERPOWER_BIN" ]] || [[ "$SCRIPT_DIR/src/bin/cyberpower_backup.rs" -nt "$CYBERPOWER_BIN" ]]; then
        echo "Building cyberpower-backup..."
        cargo build --release --manifest-path "$SCRIPT_DIR/Cargo.toml"
    fi
fi

# Run selected backups
case "$MODE" in
    pfsense)
        exec "$PFSENSE_BIN" "$PFSENSE_CONFIG"
        ;;
    ups)
        exec "$CYBERPOWER_BIN" "$CYBERPOWER_CONFIG"
        ;;
    all)
        "$PFSENSE_BIN" "$PFSENSE_CONFIG"
        "$CYBERPOWER_BIN" "$CYBERPOWER_CONFIG"
        ;;
    *)
        echo "Usage: $0 [pfsense|ups|all]"
        echo "  pfsense  - back up pfSense firewalls only"
        echo "  ups      - back up CyberPower UPS devices only"
        echo "  all      - back up everything (default)"
        exit 1
        ;;
esac

#!/bin/sh
set -e

# /data ist ein von Umbrel gemountetes Volume und gehoert beim allerersten
# Start root. Damit der unprivilegierte miner-User seine Einstellungen
# (/data/config.json) speichern kann, den Besitz einmal angleichen und danach
# per gosu die Rechte auf den miner-User fallen lassen — das eigentliche
# Mining laeuft also weiterhin unprivilegiert.
: "${DATA_DIR:=/data}"
mkdir -p "$DATA_DIR"
chown -R miner:miner "$DATA_DIR"

exec gosu miner "$@"

#!/usr/bin/env bash
# Ensayo físico sobre el único objetivo indicado por el usuario en esta sesión.
set -uo pipefail
NETNET_TEST_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$NETNET_TEST_DIR"
mkdir -p output/lab
printf '\nNetnet · prueba física sobre 192.168.0.12\n'
printf 'Cuatro efectos de 5 s, verificación ARP/PF y restauración al terminar.\n'
printf 'La contraseña, si se solicita, se introduce en esta ventana de Terminal.\n\n'
sudo "$NETNET_TEST_DIR/.venv/bin/python" tests/live_lab.py --target 192.168.0.12 2>&1 | tee output/lab/physical.log
NETNET_TEST_STATUS=${PIPESTATUS[0]}
printf '\nInforme: %s/output/lab/physical.json\n' "$NETNET_TEST_DIR"
printf 'Código de salida: %s\n' "$NETNET_TEST_STATUS"
exit "$NETNET_TEST_STATUS"

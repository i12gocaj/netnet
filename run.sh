#!/usr/bin/env bash
# Arranca netnet. Por defecto con sudo para habilitar el control completo
# (echar / limitar / priorizar). Con "--monitor" arranca en modo solo lectura.
set -e
cd "$(dirname "$0")"

if [ ! -d .venv ]; then
  echo "[netnet] creando entorno virtual..."
  python3 -m venv .venv
  NEED_DEPS=1
fi
# Reinstala dependencias solo si cambiaron, no en cada arranque.
if [ "${NEED_DEPS:-0}" = "1" ] || [ requirements.txt -nt .venv/.req-installed ]; then
  echo "[netnet] instalando dependencias..."
  .venv/bin/pip install -q --upgrade pip
  .venv/bin/pip install -q -r requirements.txt
  touch .venv/.req-installed
fi

export NETNET_HOST="${NETNET_HOST:-127.0.0.1}"
export NETNET_PORT="${NETNET_PORT:-8787}"
URL="http://$NETNET_HOST:$NETNET_PORT"

# Abre el navegador en cuanto el server responda (en segundo plano).
( for _ in $(seq 1 40); do
    curl -fsS --max-time 1 "$URL/health" >/dev/null 2>&1 && { open "$URL" 2>/dev/null || true; break; }
    sleep 0.25
  done ) &

if [ "${1:-}" = "--monitor" ]; then
  echo "[netnet] modo monitor (sin control). http://$NETNET_HOST:$NETNET_PORT"
  exec .venv/bin/python run.py
else
  echo "[netnet] modo completo (sudo). http://$NETNET_HOST:$NETNET_PORT"
  echo "[netnet] usa el boton 'Restaurar todo' o Ctrl+C para dejar la red como estaba."
  exec sudo -E .venv/bin/python run.py
fi

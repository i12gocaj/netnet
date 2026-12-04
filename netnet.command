#!/usr/bin/env bash
# netnet.command : doble clic en Finder/Dock para arrancar netnet CON control.
# - Se ejecuta dentro de Terminal.app, que ya tiene permiso TCC sobre ~/Desktop,
#   asi que root (sudo) puede leer .venv/pyvenv.cfg sin PermissionError.
# - Arranca SIEMPRE con sudo: sudo pide la contrasena en esta ventana (o usa
#   Touch ID si lo activaste). Asi el control (echar/limitar/priorizar) va.
# - Detecta si ya esta corriendo y, en ese caso, solo abre el navegador.
# - Abre el navegador automaticamente cuando el servidor responde.
#
# Para arrancar solo en modo monitor (sin sudo, sin control), usa la terminal:
#   ./run.sh --monitor
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"

HOST="${NETNET_HOST:-127.0.0.1}"
PORT="${NETNET_PORT:-8787}"
URL="http://$HOST:$PORT"
PY="$HERE/.venv/bin/python"

say() { printf '\n  \033[1;36mnetnet\033[0m  %s\n' "$1"; }
err() { printf '\n  \033[1;31mnetnet\033[0m  %s\n' "$1" >&2; }

# --- 0. Bootstrap: crea/actualiza el entorno igual que run.sh -----------------
if [ ! -x "$PY" ]; then
  say "Primera ejecucion: creando el entorno virtual..."
  python3 -m venv "$HERE/.venv"
  NEED_DEPS=1
fi
if [ "${NEED_DEPS:-0}" = "1" ] || [ requirements.txt -nt .venv/.req-installed ]; then
  say "Instalando dependencias..."
  "$HERE/.venv/bin/pip" install -q --upgrade pip
  "$HERE/.venv/bin/pip" install -q -r requirements.txt
  touch .venv/.req-installed
fi

# --- 1. Ya esta corriendo? ----------------------------------------------------
# Si algo responde en el puerto, no arrancamos otra instancia: abrimos y salimos.
if curl -fsS --max-time 1 "$URL/health" >/dev/null 2>&1; then
  say "ya estaba corriendo -> abriendo $URL"
  open "$URL"
  exit 0
fi

# Si el puerto esta ocupado pero NO responde /health, es otra cosa: avisamos.
if lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1; then
  err "El puerto $PORT esta ocupado por otro proceso (no es netnet)."
  say "Cierralo, o usa otro puerto:  NETNET_PORT=8788 open netnet.command"
  printf '\n  Pulsa Enter para cerrar.\n'; read -r _; exit 1
fi

# --- 2. Abrir el navegador cuando el server responda (en segundo plano) -------
# Corre como tu usuario (antes del sudo) para abrir en TU navegador. Ventana
# amplia para esperar a que escribas la contrasena de sudo.
( for _ in $(seq 1 120); do
    curl -fsS --max-time 1 "$URL/health" >/dev/null 2>&1 && { open "$URL"; break; }
    sleep 0.5
  done ) &

# --- 3. Arrancar con sudo (pide contrasena aqui, o Touch ID si esta activado) -
export NETNET_HOST="$HOST" NETNET_PORT="$PORT"
say "Arrancando con control. Escribe tu contrasena de admin (o usa Touch ID)."
say "Para dejar la red como estaba: boton 'Liberar todo' o Ctrl+C."
# sudo -E conserva NETNET_HOST/PORT. Ruta absoluta al python real del venv:
# no dependemos de los shims de pyenv (que el entorno de sudo no veria).
exec sudo -E "$PY" run.py

#!/usr/bin/env python3
"""Arranca netnet.

Uso:
    sudo .venv/bin/python run.py            # control completo (kick / limitar / priorizar)
    .venv/bin/python run.py                 # solo monitorizacion (sin sudo)
    .venv/bin/python run.py --open          # ademas abre el navegador

Lo mas comodo: doble clic en netnet.command (arranque en un gesto).

Variables de entorno:
    NETNET_HOST   (por defecto 127.0.0.1)
    NETNET_PORT   (por defecto 8787)
"""
import os
import socket
import sys
import threading
import time
import webbrowser

import uvicorn

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def _port_in_use(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex((host, port)) == 0


def _open_browser_when_ready(url: str, host: str, port: int) -> None:
    for _ in range(40):
        if _port_in_use(host, port):
            webbrowser.open(url)
            return
        time.sleep(0.25)


if __name__ == "__main__":
    host = os.environ.get("NETNET_HOST", "127.0.0.1")
    port = int(os.environ.get("NETNET_PORT", "8787"))
    url = f"http://{host}:{port}"
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    modo = "CONTROL (sudo)" if is_root else "MONITOR (solo lectura, sin control)"

    if _port_in_use(host, port):
        print(f"\n  netnet: el puerto {port} ya esta en uso.")
        print(f"  Si netnet ya esta corriendo, abre {url} en el navegador.")
        print(f"  Para usar otro puerto:  NETNET_PORT=8788 {sys.executable} run.py\n")
        sys.exit(1)

    if not is_root:
        print("\n  netnet: arrancando SIN sudo -> modo monitor.")
        print("  El control (echar / limitar / priorizar) requiere: sudo .venv/bin/python run.py")

    print(f"\n  netnet  [{modo}]  ->  {url}")
    print("  Ctrl+C para parar (restaura la red al salir).\n")

    if "--open" in sys.argv:
        threading.Thread(
            target=_open_browser_when_ready, args=(url, host, port), daemon=True
        ).start()

    uvicorn.run("backend.main:app", host=host, port=port, log_level="info")

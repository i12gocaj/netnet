"""Resolucion de fabricante por OUI usando la base de nmap (100% offline)."""
from __future__ import annotations

import os

_PREFIX_PATHS = [
    "/opt/homebrew/share/nmap/nmap-mac-prefixes",
    "/usr/local/share/nmap/nmap-mac-prefixes",
    "/usr/share/nmap/nmap-mac-prefixes",
]

_table: dict[str, str] = {}
_loaded = False


def _load() -> None:
    global _loaded
    if _loaded:
        return
    _loaded = True
    path = next((p for p in _PREFIX_PATHS if os.path.exists(p)), None)
    if not path:
        return
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            if line.startswith("#") or len(line) < 8:
                continue
            prefix = line[:6].upper()
            vendor = line[7:].strip()
            if vendor and all(c in "0123456789ABCDEF" for c in prefix):
                _table[prefix] = vendor


def normalize(mac: str) -> str:
    """Deja la MAC como hex en mayusculas sin separadores."""
    return "".join(c for c in mac.upper() if c in "0123456789ABCDEF")


def is_random_mac(mac: str) -> bool:
    """True si la MAC es 'locally administered' (privacidad / aleatoria)."""
    h = normalize(mac)
    if len(h) < 2:
        return False
    try:
        return bool(int(h[:2], 16) & 0x02)
    except ValueError:
        return False


# Terminos corporativos que sobran en el nombre comercial de un fabricante.
_CORP = {
    "technology", "technologies", "tech", "systems", "system", "inc", "incorporated",
    "corporation", "corp", "company", "co", "ltd", "limited", "llc", "gmbh", "holdings",
    "holding", "international", "intl", "electronics", "electronic", "communications",
    "communication", "networks", "network", "branch", "group", "industrial", "industries",
    "devices", "device", "semiconductor", "microelectronics", "digital", "global",
    "solutions", "information", "telecom", "ag", "sa", "bv", "srl", "plc",
}


def _clean(vendor: str) -> str:
    """Convierte 'Tenda Technology,Ltd.Dongguan branch' en 'Tenda'."""
    head = vendor.split(",")[0].replace(".", " ")
    tokens = [t for t in head.split() if t]
    keep: list[str] = []
    for t in tokens:
        if t.lower().strip(".,&") in _CORP:
            break
        keep.append(t)
    name = " ".join(keep) if keep else (tokens[0] if tokens else vendor)
    return name[:24].strip() or vendor[:24]


def lookup(mac: str) -> str:
    """Nombre de fabricante, o etiqueta especial si es privada/desconocida."""
    _load()
    h = normalize(mac)
    if len(h) < 6:
        return "Desconocido"
    if is_random_mac(mac):
        return "MAC privada"
    vendor = _table.get(h[:6])
    if vendor:
        return _clean(vendor)
    return "Desconocido"

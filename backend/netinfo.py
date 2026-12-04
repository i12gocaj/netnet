"""Deteccion del entorno de red: interfaz, IP/MAC propias, subred y gateway."""
from __future__ import annotations

import ipaddress
import subprocess
import socket
import psutil
from dataclasses import dataclass, asdict, field


@dataclass
class NetEnv:
    iface: str
    ip: str
    mac: str
    netmask: str
    cidr: str           # p.ej. "192.168.5.0/24"
    gateway_ip: str
    gateway_mac: str | None = None
    ipv6: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def _run(cmd: list[str]) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=5).stdout
    except Exception:
        return ""


def get_default_gateway() -> tuple[str | None, str | None]:
    """Lee el gateway y la interfaz por defecto via `route -n get default`."""
    out = _run(["route", "-n", "get", "default"])
    gw = iface = None
    for line in out.splitlines():
        s = line.strip()
        if s.startswith("gateway:"):
            gw = s.split(":", 1)[1].strip()
        elif s.startswith("interface:"):
            iface = s.split(":", 1)[1].strip()
    return gw, iface


def get_iface_info(iface: str) -> tuple[str | None, str | None, str | None]:
    """Devuelve (ip, mac, netmask_hex) leyendo `ifconfig <iface>`."""
    try:
        addresses = psutil.net_if_addrs().get(iface, [])
        inet = next((a for a in addresses if a.family == socket.AF_INET), None)
        link = next((a for a in addresses if a.family == psutil.AF_LINK), None)
        if inet and link and link.address:
            return inet.address, link.address.lower(), inet.netmask
    except (OSError, RuntimeError):
        pass
    out = _run(["/sbin/ifconfig", iface])
    ip = mac = netmask = None
    for line in out.splitlines():
        s = line.strip()
        if s.startswith("ether "):
            mac = s.split()[1]
        elif s.startswith("inet ") and "inet6" not in s:
            parts = s.split()
            ip = parts[1]
            if "netmask" in parts:
                netmask = parts[parts.index("netmask") + 1]
    return ip, mac, netmask


def _hexmask_to_cidr(ip: str, netmask_hex: str) -> str:
    try:
        bits = bin(int(netmask_hex, 16)).count("1") if netmask_hex.startswith("0x") else netmask_hex
        return str(ipaddress.ip_network(f"{ip}/{bits}", strict=False))
    except Exception:
        return f"{ip}/24"


def detect() -> NetEnv | None:
    """Detecta el entorno de red activo. Devuelve None si no hay ruta por defecto."""
    gw, iface = get_default_gateway()
    if not iface:
        return None
    ip, mac, netmask = get_iface_info(iface)
    if not ip:
        return None
    cidr = _hexmask_to_cidr(ip, netmask or "0xffffff00")
    return NetEnv(
        iface=iface,
        ip=ip,
        mac=(mac or "").lower(),
        netmask=netmask or "",
        cidr=cidr,
        gateway_ip=gw or "",
        ipv6=[a.address.split('%',1)[0] for a in psutil.net_if_addrs().get(iface,[])
              if a.family == socket.AF_INET6],
    )

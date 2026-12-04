"""Descubrimiento de dispositivos en la subred local.

Con privilegios de root usa un ARP scan activo con scapy (rapido y fiable).
Sin root, cae a un barrido de ping para poblar la cache ARP del sistema y
luego la lee con `arp -an`.
"""
from __future__ import annotations

import concurrent.futures
import ipaddress
import itertools
import os
import re
import socket
import subprocess
import threading
import time
from dataclasses import dataclass

from backend.neighbors import read_neighbors


MAX_ACTIVE_SCAN_HOSTS = 512


@dataclass
class Seen:
    ip: str
    mac: str
    hostname: str | None = None
    confirmed: bool = True
    source: str = "ARP"


def has_root() -> bool:
    return os.geteuid() == 0


# --------------------------------------------------------------------------- #
# ARP scan activo (scapy, requiere root)
# --------------------------------------------------------------------------- #
def _bounded_hosts(cidr: str, local_ip: str | None = None) -> list[str]:
    net = ipaddress.ip_network(cidr, strict=False)
    source = net
    if net.num_addresses > MAX_ACTIVE_SCAN_HOSTS + 2 and local_ip:
        ip = ipaddress.ip_address(local_ip)
        if ip in net:
            # En redes planas muy grandes prioriza el /23 donde vive este Mac.
            source = ipaddress.ip_network(f"{ip}/23", strict=False)
    return [
        str(ip)
        for ip in itertools.islice(
            (ip for ip in source.hosts() if ip in net), MAX_ACTIVE_SCAN_HOSTS
        )
    ]


def arp_scan(
    cidr: str, iface: str, timeout: float = 2.0, local_ip: str | None = None
) -> list[Seen]:
    try:
        from scapy.all import ARP, Ether, srp
    except Exception:
        return []
    # Scapy expande un CIDR a una peticion por host. Acotarlo evita que una
    # configuracion /16 o mayor genere decenas de miles de broadcasts.
    try:
        targets = _bounded_hosts(cidr, local_ip)
    except ValueError:
        return []
    if not targets:
        return []
    pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=targets)
    try:
        # retry=1: un reintento basta junto con la tabla ARP del sistema (que
        # retiene equipos dormidos). Mas reintentos inundan de broadcast la
        # malla wifi y le quitan airtime al trafico real.
        ans, _ = srp(pkt, timeout=timeout, iface=iface, verbose=0, retry=1)
    except Exception:
        return []
    found: dict[str, Seen] = {}
    for _, rcv in ans:
        mac = rcv.hwsrc.lower()
        if not valid_mac(mac):
            continue
        found[mac] = Seen(ip=rcv.psrc, mac=mac)
    return list(found.values())


# --------------------------------------------------------------------------- #
# Fallback sin root: ping sweep + lectura de la tabla ARP
# --------------------------------------------------------------------------- #
_ARP_RE = re.compile(r"\((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-fA-F:]{11,17})")


def _norm_mac(mac: str) -> str:
    parts = mac.split(":")
    if len(parts) != 6:
        return mac.lower()
    return ":".join(p.zfill(2) for p in parts).lower()


def _ping(ip: str) -> bool:
    try:
        return subprocess.run(
            ["ping", "-c", "1", "-W", "300", "-t", "1", ip],
            capture_output=True, timeout=1.5,
        ).returncode == 0
    except Exception:
        return False


def probe_neighbor(ip: str, iface: str, local_ip: str) -> str | None:
    """MAC de una respuesta ICMP observada en Ethernet; útil con ARP filtrado."""
    ip = str(ipaddress.IPv4Address(ip))
    local_ip = str(ipaddress.IPv4Address(local_ip))
    sniffer = None
    found = []
    try:
        from scapy.all import AsyncSniffer, Ether, IP, ICMP
        ready = threading.Event()
        def observe(packet):
            if Ether in packet and IP in packet and ICMP in packet and packet[ICMP].type == 0:
                if packet[IP].src == ip and packet[IP].dst == local_ip and valid_mac(packet[Ether].src):
                    found.append(packet[Ether].src.lower())
        sniffer = AsyncSniffer(iface=iface, filter=f"icmp and src host {ip} and dst host {local_ip}",
                              prn=observe, store=False, started_callback=ready.set, timeout=4)
        sniffer.start()
        if ready.wait(1.5):
            subprocess.run(["/sbin/ping", "-n", "-c", "1", "-W", "800", "-t", "2", "-S", local_ip, ip],
                           capture_output=True, timeout=2.5)
    except Exception:
        return None
    finally:
        if sniffer:
            try:
                sniffer.stop()
            except Exception:
                pass
    return found[0] if found else None


def ping_sweep(cidr: str, local_ip: str | None = None) -> set[str]:
    hosts = _bounded_hosts(cidr, local_ip)
    with concurrent.futures.ThreadPoolExecutor(max_workers=24) as ex:
        return {ip for ip, alive in zip(hosts, ex.map(_ping, hosts)) if alive}


def read_arp_table(cidr: str | None = None, iface: str | None = None) -> list[Seen]:
    try:
        network = ipaddress.ip_network(cidr, strict=False) if cidr else None
    except ValueError:
        return []
    native = read_neighbors()
    if native:
        return [Seen(ip, mac, confirmed=False, source="Caché ARP")
                for ip, mac, interface in native
                if (not iface or interface == iface)
                and (not network or ipaddress.ip_address(ip) in network)
                and valid_mac(mac)]
    try:
        out = subprocess.run(["arp", "-an"], capture_output=True, text=True, timeout=5).stdout
    except Exception:
        return []
    found: dict[str, Seen] = {}
    for line in out.splitlines():
        if iface and not re.search(rf"\bon {re.escape(iface)}(?:\s|$)", line):
            continue
        m = _ARP_RE.search(line)
        if not m:
            continue
        ip = m.group(1)
        mac = _norm_mac(m.group(2))
        if network and ipaddress.ip_address(ip) not in network:
            continue
        if not valid_mac(mac):
            continue
        found[mac] = Seen(ip=ip, mac=mac, confirmed=False, source="Caché ARP")
    return list(found.values())


def scan(
    cidr: str,
    iface: str,
    local_ip: str | None = None,
    *,
    active: bool = True,
) -> list[Seen]:
    """Devuelve los dispositivos vistos combinando el escaneo ARP activo (si hay
    root) con la tabla ARP del sistema. La tabla retiene equipos que no
    respondieron en este instante (p.ej. moviles con el WiFi en reposo), asi
    que evita que parpadeen a 'desconectado'."""
    seen: dict[str, Seen] = {}
    responders: set[str] = set()
    if active and has_root():
        for s in arp_scan(cidr, iface, local_ip=local_ip):
            seen[s.mac] = s
    elif active:
        responders = ping_sweep(cidr, local_ip)
    for s in read_arp_table(cidr, iface):
        if s.ip in responders:
            s.confirmed, s.source = True, "ICMP"
        seen.setdefault(s.mac, s)   # complementa sin pisar lo recien visto
    return list(seen.values())


def valid_mac(mac: str) -> bool:
    """Una dirección Ethernet individual, nunca multicast ni la dirección nula."""
    return bool(
        re.fullmatch(r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}", mac)
        and mac != "00:00:00:00:00:00"
        and not (int(mac[:2], 16) & 1)
    )


# --------------------------------------------------------------------------- #
# Resolucion de hostname (reverse DNS con timeout corto)
# --------------------------------------------------------------------------- #
_resolver = concurrent.futures.ThreadPoolExecutor(max_workers=8)
_resolver_lock = threading.Lock()
_resolver_pending: dict[str, concurrent.futures.Future] = {}
_resolver_cache: dict[str, tuple[float, str | None]] = {}


def resolve_hostname(ip: str, timeout: float = 0.6) -> str | None:
    return resolve_hostnames([ip], timeout).get(ip)


def invalidate_hostname(ip: str) -> None:
    """Una IP con otro propietario no puede heredar su DNS en caché."""
    with _resolver_lock:
        _resolver_cache.pop(ip, None)
        pending = _resolver_pending.pop(ip, None)
        if pending:
            pending.cancel()


def resolve_hostnames(ips: list[str], timeout: float = 0.8) -> dict[str, str]:
    """Resuelve un lote en paralelo sin encolar duplicados por cada escaneo."""
    now = time.monotonic()
    wanted = list(dict.fromkeys(ip for ip in ips if ip))
    futures: dict[concurrent.futures.Future, str] = {}
    result: dict[str, str] = {}
    with _resolver_lock:
        for ip in wanted:
            cached = _resolver_cache.get(ip)
            if cached and cached[0] > now:
                if cached[1]:
                    result[ip] = cached[1]
                continue
            fut = _resolver_pending.get(ip)
            if fut is None:
                fut = _resolver.submit(_reverse_dns, ip)
                _resolver_pending[ip] = fut
            futures[fut] = ip

    if futures:
        done, _ = concurrent.futures.wait(futures, timeout=timeout)
        with _resolver_lock:
            for fut in done:
                ip = futures[fut]
                if _resolver_pending.get(ip) is not fut:
                    continue
                try:
                    name = fut.result()
                except Exception:
                    name = None
                ttl = 600.0 if name else 60.0
                _resolver_cache[ip] = (time.monotonic() + ttl, name)
                if _resolver_pending.get(ip) is fut:
                    _resolver_pending.pop(ip, None)
                if name:
                    result[ip] = name
    return result


def _reverse_dns(ip: str) -> str | None:
    try:
        name = socket.gethostbyaddr(ip)[0]
    except Exception:
        return None
    if not name:
        return None
    name = name.rstrip(".")
    # Acorta FQDN largos del estilo "host.lan" o "host.local"
    return name

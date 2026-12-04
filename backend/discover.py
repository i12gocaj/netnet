"""Identificacion avanzada de dispositivos por mDNS (Bonjour) y SSDP (UPnP).

Muchos equipos que solo se ven por IP (altavoces, TVs, IoT, moviles con MAC
privada) anuncian su nombre y modelo por estos protocolos. Esto los pone cara.
"""
from __future__ import annotations

import concurrent.futures
import ipaddress
import re
import socket
import threading
import time
import urllib.request
import urllib.parse
import xml.etree.ElementTree as ET

# Servicios mDNS habituales en una casa.
_MDNS_SERVICES = [
    "_googlecast._tcp.local.", "_airplay._tcp.local.", "_raop._tcp.local.",
    "_spotify-connect._tcp.local.", "_hap._tcp.local.", "_homekit._tcp.local.",
    "_printer._tcp.local.", "_ipp._tcp.local.", "_ipps._tcp.local.",
    "_amzn-wplay._tcp.local.", "_amzn-alexa._tcp.local.", "_http._tcp.local.",
    "_workstation._tcp.local.", "_device-info._tcp.local.", "_smb._tcp.local.",
    "_sonos._tcp.local.", "_googlezone._tcp.local.", "_miio._udp.local.",
]


def _decode(v) -> str:
    if isinstance(v, bytes):
        try:
            return v.decode("utf-8", "ignore")
        except Exception:
            return ""
    return str(v)


def _strip_service(name: str) -> str:
    return re.split(r"\._", name, 1)[0]


# Una sola instancia de Zeroconf navega en segundo plano y va acumulando lo que
# ve; no se recrea en cada ciclo (eso churn-eaba sockets multicast cada 60s).
_zc = None
_zc_browsers = []
# Registros por servicio: una IP puede cambiar de dueño por DHCP.
_zc_found: dict[tuple[str, str], dict] = {}
_zc_lock = threading.Lock()
_zc_started = False


class _MdnsListener:
    def add_service(self, zc, type_, name):
        self._handle(zc, type_, name)

    def update_service(self, zc, type_, name):
        self._handle(zc, type_, name)

    def remove_service(self, zc, type_, name):
        with _zc_lock:
            _zc_found.pop((type_, name), None)

    def _handle(self, zc, type_, name):
        try:
            info = zc.get_service_info(type_, name, timeout=1500)
        except Exception:
            return
        if not info:
            return
        props = {}
        for k, v in (info.properties or {}).items():
            key = _decode(k).lower()
            if key:
                props[key] = _decode(v)
        friendly = props.get("fn") or props.get("n") or _strip_service(name)
        model = props.get("md") or props.get("model") or props.get("am") or props.get("ty") or ""
        try:
            addrs = info.parsed_addresses()
        except Exception:
            addrs = []
        with _zc_lock:
            now = time.time()
            _zc_found[(type_, name)] = {
                "addresses": [a.split('%',1)[0] for a in addrs],
                "source": "mDNS", "name": friendly, "model": model,
                "services": [type_.removesuffix(".local.")], "observed_at": now,
                "expires_at": now + min(300, max(1, getattr(info, "host_ttl", 120))),
            }


def _mdns_snapshot() -> dict[str, dict]:
    with _zc_lock:
        now = time.time()
        for key in list(_zc_found):
            if _zc_found[key]["expires_at"] <= now:
                del _zc_found[key]
        out: dict[str, dict] = {}
        for value in _zc_found.values():
            signal = {k: v for k, v in value.items() if k != "addresses"}
            for addr in value["addresses"]:
                out.setdefault(addr, {"signals": []})["signals"].append(dict(signal))
        return out


def mdns_probe(timeout: float = 4.0) -> dict[str, dict]:
    """Devuelve lo acumulado por mDNS hasta ahora. Mantiene una unica instancia
    de Zeroconf navegando en segundo plano (no se recrea cada ciclo). ip ->
    {name, model}."""
    global _zc, _zc_browsers, _zc_started
    try:
        from zeroconf import ServiceBrowser, Zeroconf
    except Exception:
        return {}
    fresh = False
    with _zc_lock:
        if not _zc_started:
            try:
                _zc = Zeroconf()
                listener = _MdnsListener()
                for svc in _MDNS_SERVICES:
                    try:
                        _zc_browsers.append(ServiceBrowser(_zc, svc, listener))
                    except Exception:
                        pass
                _zc_started = True
                fresh = True
            except Exception:
                _zc = None
    if fresh:                       # primera vez: deja que se pueble
        time.sleep(timeout)
    return _mdns_snapshot()


def shutdown() -> None:
    """Cierra la instancia de Zeroconf (al salir del programa)."""
    global _zc, _zc_browsers, _zc_started
    with _zc_lock:
        zc, browsers = _zc, _zc_browsers
        _zc, _zc_browsers, _zc_started = None, [], False
    for browser in browsers:
        try:
            browser.cancel()
        except Exception:
            pass
    if zc:
        try:
            zc.close()
        except Exception:
            pass
    with _zc_lock:
        _zc_found.clear()


def _parse_headers(text: str) -> dict[str, str]:
    out = {}
    for line in text.split("\r\n")[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            out[k.strip().lower()] = v.strip()
    return out


def ssdp_probe(timeout: float = 3.0) -> dict[str, dict]:
    """Descubre dispositivos UPnP. Devuelve ip -> {location, server}."""
    msg = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST:239.255.255.250:1900\r\n"
        'MAN:"ssdp:discover"\r\n'
        "MX:2\r\n"
        "ST:ssdp:all\r\n\r\n"
    ).encode()
    found: dict[str, dict] = {}
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        s.sendto(msg, ("239.255.255.250", 1900))
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            s.settimeout(max(0.01, deadline - time.monotonic()))
            try:
                data, addr = s.recvfrom(2048)
            except socket.timeout:
                break
            except Exception:
                break
            headers = _parse_headers(data.decode("utf-8", "ignore"))
            cur = found.setdefault(addr[0], {})
            if headers.get("location"):
                cur["location"] = headers["location"]
            if headers.get("server"):
                cur["server"] = headers["server"]
    except Exception:
        pass
    finally:
        if "s" in locals():
            s.close()
    return found


def _safe_location(responder_ip: str, url: str) -> bool:
    """Solo permite descriptores HTTP servidos por el propio equipo SSDP."""
    try:
        parsed = urllib.parse.urlsplit(url)
        host = parsed.hostname
        return (
            parsed.scheme in ("http", "https")
            and parsed.username is None
            and parsed.password is None
            and host is not None
            and ipaddress.ip_address(host) == ipaddress.ip_address(responder_ip)
        )
    except (ValueError, TypeError):
        return False


def fetch_device_xml(url: str, timeout: float = 2.0, expected_ip: str | None = None) -> dict:
    if expected_ip and not _safe_location(expected_ip, url):
        return {}
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "netnet"})
        # Valida ANTES de cada redirección; comprobar solo la URL final llegaba tarde.
        class LocalRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                if expected_ip and not _safe_location(expected_ip, newurl):
                    raise ValueError("Redirección SSDP fuera del dispositivo")
                return super().redirect_request(req, fp, code, msg, headers, newurl)

        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), LocalRedirect())
        with opener.open(req, timeout=timeout) as r:
            if expected_ip and not _safe_location(expected_ip, r.geturl()):
                return {}
            xml = r.read(20000)
        root = ET.fromstring(xml)
    except Exception:
        return {}

    # Solo el dispositivo principal; un subdispositivo no debe prestar su modelo.
    device = next((el for el in root if el.tag.rsplit("}", 1)[-1] == "device"), None)
    if device is None:
        return {}
    def tag(t):
        return next((el.text.strip() for el in device
                     if el.tag.rsplit("}", 1)[-1] == t and el.text), None)

    return {"name": tag("friendlyName"), "model": tag("modelName")}


def discover_all(timeout: float = 4.0) -> dict[str, dict]:
    """Combina mDNS + SSDP. Devuelve ip -> {name, model}."""
    out = mdns_probe(timeout)

    try:
        ssdp = ssdp_probe(min(3.0, timeout))
        locs = [
            (ip, h["location"])
            for ip, h in ssdp.items()
            if h.get("location") and _safe_location(ip, h["location"])
        ][:40]
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
            for ip, xml in ex.map(
                lambda t: (t[0], fetch_device_xml(t[1], expected_ip=t[0])), locs
            ):
                if xml.get("name") or xml.get("model"):
                    now = time.time()
                    out.setdefault(ip, {"signals": []})["signals"].append({
                        **xml, "source": "SSDP", "services": ["UPnP"],
                        "observed_at": now, "expires_at": now + 120,
                    })
    except Exception:
        pass

    return out

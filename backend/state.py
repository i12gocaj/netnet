"""Estado central compartido entre los hilos de escaneo, monitor y la API."""
from __future__ import annotations

import os
import ipaddress
import json
import re
import threading
import time
from dataclasses import asdict, dataclass, field

from backend import db, oui, scanner
from backend.identity import classify

OFFLINE_AFTER = 180.0  # segundos sin detectar -> se marca offline (margen para moviles en reposo)


@dataclass
class Device:
    mac: str
    ip: str = ""
    hostname: str | None = None
    model: str | None = None
    vendor: str = "Desconocido"
    alias: str | None = None
    random_mac: bool = False
    first_seen: float = 0.0
    last_seen: float = 0.0
    online: bool = True
    is_gateway: bool = False
    is_self: bool = False
    trusted: bool = False
    rtt_ms: float | None = None
    rx_bps: float | None = None
    tx_bps: float | None = None
    rx_total: float | None = None  # bytes acumulados desde que empezo la medicion
    tx_total: float | None = None
    managed: bool = False
    action: str = "none"           # none | kick | limit | watch | throttled | prioritize
    limit_kbps: int | None = None
    expires_at: float | None = None  # instante en que un "medir"/auditoria se deshace solo
    open_ports: list = field(default_factory=list)
    name_source: str | None = None
    model_source: str | None = None
    services: list[str] = field(default_factory=list)
    discovery_sources: list[str] = field(default_factory=list)
    address_since: float = 0.0
    address_current: bool = True
    lab_profile: str | None = None
    ipv6: list[str] = field(default_factory=list)
    observing: bool = False
    lab_state: dict | None = None
    recon: dict | None = None

    @property
    def name(self) -> str:
        if self.alias:
            return self.alias
        if self.hostname:
            return self.hostname
        if self.model:
            return self.model
        if self.vendor and self.vendor not in ("Desconocido", "MAC privada"):
            return self.vendor
        return f"Dispositivo {self.mac[-8:].lower()}" if self.mac else self.ip or "Sin identificar"

    def to_dict(self) -> dict:
        d = asdict(self)
        d["name"] = self.name
        d["identity"] = classify(self)
        d["presence"] = "online" if self.online else ("offline" if self.last_seen else "unconfirmed")
        return d


def _nice_name(name: str | None) -> str | None:
    """Limpia nombres de mDNS/SSDP: descarta IDs hex/UUID, parte util de raop."""
    if not name:
        return None
    name = name.strip()
    if "@" in name:                       # raop airplay: "MAC@Nombre legible"
        name = name.split("@", 1)[1].strip()
    name = re.sub(r"\s*\[[^\]]*\]?\s*$", "", name)    # quita sufijo "[FFA1C]"
    compact = name.replace("-", "").replace(" ", "").replace("_", "")
    if re.fullmatch(r"[0-9a-fA-F]{12,}", compact):    # id hex o uuid: inutil
        return None
    return name or None


def _nice_model(model: str | None) -> str | None:
    if not model:
        return None
    model = model.strip()
    if re.fullmatch(r"[\d,.\s]+", model):             # "0,1,2" y ruido similar
        return None
    return model or None


class State:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self._persist_lock = threading.Lock()
        self._saved_details: dict[str, dict] = {}
        self.devices: dict[str, Device] = {}
        self.unresolved: dict[str, dict] = {}
        self.env = None
        self.health: dict = {}
        self.audit_active = False     # auditoria de consumo en curso
        self.audit_until = 0.0        # instante en que la auditoria se auto-detiene
        self.audit_macs: set[str] = set()  # solo equipos iniciados por la auditoria global

    def set_env(self, env) -> None:
        self.env = env

    def load_known(self) -> None:
        """Recupera el inventario de esta subred; ningún registro prueba presencia."""
        network = ipaddress.ip_network(self.env.cidr, strict=False)
        with self.lock:
            for mac, row in db.get_meta().items():
                try:
                    if ipaddress.ip_address(row.get("ip") or "") not in network:
                        continue
                except ValueError:
                    continue
                try:
                    saved = json.loads(row.get("identity_json") or "{}")
                except (ValueError, TypeError):
                    saved = {}
                self.devices[mac] = Device(
                    mac=mac, ip=row["ip"], alias=row["alias"],
                    vendor="MAC privada" if oui.is_random_mac(mac) else row["vendor"] or "Desconocido",
                    hostname=row.get("hostname"), model=row.get("model"), online=False,
                    first_seen=row["first_seen"] or 0, last_seen=row.get("last_confirmed") or 0,
                    trusted=bool(row["trusted"]), random_mac=oui.is_random_mac(mac),
                    name_source=saved.get("name_source"), model_source=saved.get("model_source"),
                    services=saved.get("services", []), discovery_sources=saved.get("discovery_sources", []),
                    is_gateway=row["ip"] == self.env.gateway_ip, is_self=mac == self.env.mac,
                    address_current=False,
                )

    def _save_details(self) -> None:
        # Serializa snapshots + escritura sin retener el lock del WebSocket.
        # Solo persiste filas modificadas, no todo el inventario cada segundo.
        with self._persist_lock:
            with self.lock:
                rows = [{key: getattr(d, key) for key in (
                    "mac", "ip", "hostname", "model", "name_source", "model_source",
                    "services", "discovery_sources", "last_seen",
                )} for d in self.devices.values()]
            changed = [r for r in rows if self._saved_details.get(r["mac"]) != r]
            db.save_details(changed)
            self._saved_details.update({r["mac"]: r for r in changed})

    def get(self, mac: str) -> Device | None:
        with self.lock:
            return self.devices.get(mac)

    def update_from_scan(self, seen_list) -> list[Device]:
        """Fusiona el resultado de un escaneo. Devuelve los dispositivos nuevos."""
        now = time.time()
        preferred = {}
        for seen in seen_list:
            previous = preferred.get(seen.ip)
            if previous is None or (seen.confirmed and not previous.confirmed):
                preferred[seen.ip] = seen
        seen_list = list(preferred.values())
        new_devices: list[Device] = []
        vendors = {s.mac: oui.lookup(s.mac) for s in seen_list}
        new_macs = db.upsert_devices(
            [(s.mac, vendors[s.mac], now) for s in seen_list]
        )
        meta = db.get_meta()
        with self.lock:
            for s in seen_list:
                mac = s.mac
                dev = self.devices.get(mac)
                if dev is None:
                    dev = Device(mac=mac)
                    dev.vendor = vendors[mac]
                    dev.random_mac = oui.is_random_mac(mac)
                    m = meta.get(mac, {})
                    dev.first_seen = m.get("first_seen") or now
                    dev.online = False
                    dev.alias = m.get("alias")
                    dev.trusted = bool(m.get("trusted"))
                    self.devices[mac] = dev
                    if mac in new_macs:
                        new_devices.append(dev)
                confirmed = getattr(s, "confirmed", True)
                if vendors[mac] != "Desconocido" or dev.vendor == "Desconocido":
                    dev.vendor = vendors[mac]
                # La caché ARP no puede reapuntar un control ni sobrescribir una IP viva.
                if s.ip and (confirmed or not dev.ip or (not dev.online and not dev.managed)):
                    if dev.ip != s.ip or not dev.address_since or not dev.address_current:
                        scanner.invalidate_hostname(s.ip)
                        dev.address_since = now
                        dev.rtt_ms = None
                        dev.open_ports = []
                        if dev.name_source == "DNS inverso":
                            dev.hostname, dev.name_source = None, None
                    dev.ip = s.ip
                if s.hostname:
                    dev.hostname = s.hostname
                    dev.name_source = "DNS inverso"
                source = getattr(s, "source", "ARP")
                dev.discovery_sources = sorted(set(dev.discovery_sources + [source]))
                if s.ip == dev.ip:
                    self.unresolved.pop(dev.ip, None)
                    dev.address_current = True
                    for other in self.devices.values():
                        if other.mac != mac and other.ip == dev.ip:
                            other.online, other.rtt_ms = False, None
                            other.address_current = False
                if confirmed:
                    dev.last_seen = now
                    dev.online = True
                if self.env:
                    dev.is_gateway = dev.ip == self.env.gateway_ip
                    dev.is_self = mac == self.env.mac or dev.ip == self.env.ip
            for dev in self.devices.values():
                if now - dev.last_seen > OFFLINE_AFTER:
                    dev.online = False
        self._save_details()
        return new_devices

    def apply_identity(self, ident: dict) -> None:
        """Aplica nombres/modelos descubiertos por mDNS/SSDP (mapa ip -> info)."""
        with self.lock:
            # Prefiere la asociación confirmada más reciente si una IP se recicló.
            byip = {d.ip: d for d in self.devices.values() if d.ip and d.address_current}
            byip.update({ip: d for d in self.devices.values() for ip in d.ipv6})
            for ip, info in ident.items():
                d = byip.get(ip)
                if not d:
                    try:
                        if not self.env or ipaddress.ip_address(ip) not in ipaddress.ip_network(self.env.cidr, strict=False):
                            continue
                    except ValueError:
                        continue
                    signals = [s for s in info.get("signals", []) if s.get("expires_at", 0) > time.time()]
                    if signals:
                        names = [_nice_name(s.get("name")) for s in signals]
                        models = [_nice_model(s.get("model")) for s in signals]
                        self.unresolved[ip] = {
                            "ip": ip, "name": next((n[:80] for n in names if n), ip),
                            "model": next((m[:100] for m in models if m), None),
                            "sources": sorted({s["source"] for s in signals}),
                            "expires_at": min(max(s["expires_at"] for s in signals),
                                              max(s["observed_at"] for s in signals) + OFFLINE_AFTER),
                        }
                    continue
                for signal in info.get("signals", []):
                    if signal.get("expires_at", 0) <= time.time():
                        continue
                    if signal.get("observed_at", 0) < d.address_since:
                        continue
                    source = signal["source"]
                    d.last_seen = max(d.last_seen, signal["observed_at"])
                    d.online = time.time() - d.last_seen <= OFFLINE_AFTER
                    name = _nice_name(signal.get("name"))
                    model = _nice_model(signal.get("model"))
                    if name and (not d.hostname or d.name_source in (None, "DNS inverso", source)):
                        d.hostname, d.name_source = name[:80], source
                    if model and (not d.model or d.model_source in (None, source)):
                        d.model, d.model_source = model[:100], source
                    d.services = sorted(set(d.services + signal.get("services", [])))[:32]
                    d.discovery_sources = sorted(set(d.discovery_sources + [source]))
        self._save_details()

    def apply_ipv6(self, rows) -> None:
        """Asocia NDP pasivo por MAC; la caché no demuestra presencia."""
        additions = []
        rows=list(rows)
        with self.lock: unknown=any(mac not in self.devices for _,mac,iface in rows if iface==self.env.iface)
        meta=db.get_meta() if unknown else {}
        with self.lock:
            for ip, mac, iface in rows:
                if iface != self.env.iface or not scanner.valid_mac(mac): continue
                address = ipaddress.ip_address(ip)
                if address.version != 6 or address.is_multicast or address.is_unspecified: continue
                dev = self.devices.get(mac)
                for other in self.devices.values():
                    if other.mac != mac and ip in other.ipv6: other.ipv6.remove(ip)
                if dev is None:
                    saved=meta.get(mac,{})
                    dev = self.devices[mac] = Device(mac=mac, vendor=oui.lookup(mac),
                        random_mac=oui.is_random_mac(mac), online=False, first_seen=saved.get('first_seen') or time.time(),
                        alias=saved.get('alias'),trusted=bool(saved.get('trusted')),
                        hostname=saved.get('hostname'),model=saved.get('model'),
                        is_self=mac == self.env.mac)
                    additions.append((mac, dev.vendor, dev.first_seen))
                if ip not in dev.ipv6: dev.ipv6 = (dev.ipv6 + [ip])[-16:]
                if 'NDP' not in dev.discovery_sources: dev.discovery_sources = sorted(dev.discovery_sources + ['NDP'])
        if additions: db.upsert_devices(additions)

    def confirm_presence(self, mac: str, ip: str, rtt: float | None) -> None:
        with self.lock:
            d = self.devices.get(mac)
            if d and d.ip == ip and d.address_current:
                d.rtt_ms = rtt
                if rtt is not None:
                    d.last_seen, d.online = time.time(), True

    def apply_rates(self, rates: dict) -> None:
        """Vuelca el consumo medido (ip -> {rx_bps, tx_bps, rx_total, tx_total})."""
        with self.lock:
            for d in self.devices.values():
                r = rates.get(d.ip) if d.ip else None
                if r:
                    d.rx_bps = r["rx_bps"]
                    d.tx_bps = r["tx_bps"]
                    d.rx_total = r.get("rx_total")
                    d.tx_total = r.get("tx_total")
                else:
                    d.rx_bps = None
                    d.tx_bps = None
                    d.rx_total = None
                    d.tx_total = None

    def set_audit(
        self, active: bool, until: float = 0.0, macs: set[str] | None = None
    ) -> None:
        with self.lock:
            self.audit_active = active
            self.audit_until = until
            self.audit_macs = set(macs or ()) if active else set()

    def remove_audit_member(self, mac: str) -> None:
        with self.lock:
            self.audit_macs.discard(mac)

    def get_audit(self) -> tuple:
        with self.lock:
            return self.audit_active, self.audit_until

    def get_audit_members(self) -> set[str]:
        with self.lock:
            return set(self.audit_macs)

    def snapshot(self) -> dict:
        with self.lock:
            devs = [d.to_dict() for d in self.devices.values()]
            audit_active = self.audit_active
            audit_until = self.audit_until
            audit_macs = set(self.audit_macs)
            unresolved = [dict(d) for d in self.unresolved.values() if d["expires_at"] > time.time()]
        devs.sort(key=lambda d: (not d["online"], not d["is_gateway"],
                                int(ipaddress.ip_address(d["ip"])) if d["ip"] else 0))
        online = sum(1 for d in devs if d["online"])
        watching = sum(
            1 for d in devs if d["mac"] in audit_macs and d["action"] == "watch"
        )
        return {
            "ts": time.time(),
            "env": self.env.to_dict() if self.env else {},
            "health": self.health,
            "devices": devs,
            "unresolved_devices": unresolved,
            "stats": {
                "total": len(devs),
                "online": online,
                "managed": sum(1 for d in devs if d["managed"]),
                "new_24h": db.count_events_since("nuevo", time.time() - 86400),
            },
            "audit": {
                "active": audit_active,
                "watching": watching,
                "remaining": max(0, int(audit_until - time.time())) if audit_active else 0,
            },
            "events": db.recent_events(40),
            "root": os.geteuid() == 0,
        }

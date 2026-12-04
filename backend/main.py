"""netnet: aplicacion FastAPI. API REST + WebSocket en tiempo real + hilos
de escaneo y monitorizacion. Sirve el frontend estatico."""
from __future__ import annotations

import asyncio
import concurrent.futures
import ipaddress
import math
import os
import re
import socket
import statistics
import threading
import time
import uuid
import urllib.parse
import urllib.request
from contextlib import asynccontextmanager
from functools import wraps

from fastapi import Body, FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from backend import db, discover, meter, netinfo, scanner, lab, wake, recon
from backend.continuous import ContinuousMap
from backend.domain_history import DomainHistory
from backend.http_tricks import HTTPTricks
from backend.neighbors import read_neighbors
from backend.control import Controller
from backend.monitor import HealthMonitor, ping_once
from backend.state import State
from backend.guard import GatewayGuard

ROOT = os.path.dirname(os.path.dirname(__file__))
FRONTEND = os.path.join(ROOT, "frontend")

SCAN_INTERVAL = 18.0              # refresco; normalmente lee la tabla ARP local
ACTIVE_SCAN_EVERY = 60.0          # ARP/ping completo; entre medias solo tabla local
RTT_EVERY = 1                      # cada ciclo mide un lote, no toda la red
RTT_BATCH_SIZE = 24                # distribuye las sondas y evita bloquear el escaneo
PRIORITIZE_OTHERS_KBPS = 1500     # banda que se deja a los "no prioritarios"
WATCH_TTL = 180.0                 # un "medir" individual se deshace solo pasado este tiempo
AUDIT_TTL = 120.0                 # una auditoria completa se auto-detiene pasado este tiempo
AUDIT_MAX_DEVICES = 32            # limite operativo: no interceptar una red enorme entera
REAPER_INTERVAL = 1.0             # caducidad rápida de mediciones y perfiles de laboratorio
SCAN_COOLDOWN = 10.0              # evita barridos manuales repetidos

STATE = State()
GUARD = GatewayGuard()
MON: HealthMonitor | None = None
CTL: Controller | None = None
METER: meter.Meter | None = None
CONTINUOUS: ContinuousMap | None = None
EXPERIMENTS: lab.Experiments | None = None
HISTORY = DomainHistory()
HTTP_TRICKS: HTTPTricks | None = None
_recon_slots = threading.BoundedSemaphore(2)
_recon_cache = {}
_scan_stop = threading.Event()
_speedtest_lock = asyncio.Lock()
_audit_lock = threading.Lock()
_network_scan_lock = threading.Lock()
_last_manual_scan = 0.0
_rtt_pool = concurrent.futures.ThreadPoolExecutor(max_workers=8)
_rtt_cursor = 0
_dns_cursor = 0
_payload_lock = threading.Lock()
_payload_cache: dict | None = None
_payload_cache_at = 0.0
_control_lock = threading.RLock()
_port_scan_slots = threading.BoundedSemaphore(2)
_port_scan_cache: dict[str, tuple[float, list[dict]]] = {}
_port_scan_cache_lock = threading.Lock()

COMMON_PORTS = {
    22: "SSH", 23: "Telnet", 53: "DNS", 80: "HTTP", 139: "SMB", 443: "HTTPS",
    445: "SMB", 554: "RTSP", 631: "IPP", 1883: "MQTT", 3389: "RDP", 5000: "UPnP",
    5900: "VNC", 8008: "Chromecast", 8009: "Chromecast", 8080: "HTTP-alt",
    8443: "HTTPS-alt", 9100: "Impresora", 62078: "iPhone-sync",
}
# Puertos que conviene marcar como potencialmente inseguros si estan abiertos.
RISKY_PORTS = {23, 2323, 21, 445, 139, 3389, 5900, 554}


# --------------------------------------------------------------------------- #
# Hilos de fondo
# --------------------------------------------------------------------------- #
def _scan_loop() -> None:
    global _rtt_cursor, _dns_cursor
    env = STATE.env
    cycle = 0
    next_active_scan = 0.0
    # Barrido espaciado: el ping-sweep (sin root) carga la red y el ARP scan
    # (con root) inunda de broadcast la malla wifi. Nos apoyamos en la tabla ARP
    # del sistema (retiene equipos dormidos) para espaciar el barrido activo y
    # dejar airtime al trafico real.
    base = SCAN_INTERVAL
    while not _scan_stop.wait(0.5 if cycle == 0 else base):
        cycle += 1
        try:
            now_mono = time.monotonic()
            audit_active, _ = STATE.get_audit()
            active_scan = now_mono >= next_active_scan and not audit_active
            with _network_scan_lock:
                seen = scanner.scan(
                    env.cidr, env.iface, env.ip, active=active_scan
                )
            if active_scan:
                next_active_scan = now_mono + ACTIVE_SCAN_EVERY
            _apply_scan(seen)
            # Con control activo: reapunta equipos gestionados que cambiaron de
            # IP (DHCP) y, si hay una priorizacion en curso, frena a los nuevos.
            if os.geteuid() == 0 and CTL is not None:
                with STATE.lock:
                    managed = [(d.mac, d.ip) for d in STATE.devices.values() if d.managed and d.online and d.ip]
                    prioritizing = any(d.action == "prioritize" for d in STATE.devices.values())
                for mac_, ip_ in managed:
                    old_ip = CTL.retarget(mac_, ip_)
                    if old_ip and METER:
                        METER.retarget(old_ip, ip_)
                if prioritizing:
                    _throttle_new_devices()
            # Resolver hostnames de los que aun no tienen
            with STATE.lock:
                pending = [d for d in STATE.devices.values() if d.online and not d.hostname]
            start = _dns_cursor % len(pending) if pending else 0
            batch = (pending[start:] + pending[:start])[:24]
            _dns_cursor = start + len(batch)
            targets = [(d.mac, d.ip) for d in batch]
            names = scanner.resolve_hostnames([ip for _, ip in targets], timeout=0.8)
            if names:
                with STATE.lock:
                    for mac, ip in targets:
                        d = STATE.devices.get(mac)
                        if d and d.ip == ip and d.address_current and not d.hostname and ip in names:
                            d.hostname, d.name_source = names[ip], "DNS inverso"
                STATE._save_details()
            # RTT por host en lotes concurrentes. Un equipo que no responde ya
            # no puede detener todo el ciclo de descubrimiento durante minutos.
            if cycle % RTT_EVERY == 0 and not audit_active:
                with STATE.lock:
                    owners = {d.ip: d.mac for d in STATE.devices.values() if d.online}
                    online = [d for d in STATE.devices.values() if d.ip and d.address_current and owners.get(d.ip, d.mac) == d.mac]
                if online:
                    start = _rtt_cursor % len(online)
                    ordered = online[start:] + online[:start]
                    batch = ordered[:RTT_BATCH_SIZE]
                    _rtt_cursor = (start + len(batch)) % len(online)
                    probes = {_rtt_pool.submit(ping_once, d.ip, 500): (d.mac, d.ip) for d in batch}
                    done, pending_probes = concurrent.futures.wait(probes, timeout=2.2)
                    for fut in pending_probes:
                        fut.cancel()
                    neighbors = {(s.mac, s.ip) for s in scanner.read_arp_table(env.cidr, env.iface)}
                    for fut in done:
                        mac, ip = probes[fut]
                        try:
                            rtt = fut.result()
                        except Exception:
                            rtt = None
                        if (mac, ip) in neighbors or mac == env.mac:
                            STATE.confirm_presence(mac, ip, rtt)
                    STATE._save_details()
        except Exception as exc:  # nunca matar el hilo
            db.record_event("error", "", f"scan: {exc}")


def _apply_scan(seen) -> None:
    env = STATE.env
    GUARD.observe_neighbors(seen)
    if env and scanner.valid_mac(env.mac):
        seen = [s for s in seen if s.mac != env.mac]
        seen.append(scanner.Seen(ip=env.ip, mac=env.mac, source="Interfaz local"))
    for dev in STATE.update_from_scan(seen):
        db.record_event("nuevo", dev.mac, f"{dev.name} ({dev.ip})")
    if CTL and env:
        with _control_lock:
            owners = {record.ip: record.mac for record in seen if record.confirmed}
            for mac, victim in CTL.status()["victims"].items():
                owner = owners.get(victim["ip"])
                if owner and owner != mac and owner != env.mac:
                    if EXPERIMENTS: EXPERIMENTS.cancel(mac)
                    if HTTP_TRICKS: HTTP_TRICKS.cancel(mac,restore=False)
                    CTL.restore(mac, current_owner_mac=owner)
                    if METER:
                        METER.remove(victim["ip"])
                    device = STATE.get(mac)
                    if device:
                        device.managed, device.action = False, "none"
                        device.expires_at, device.limit_kbps, device.lab_profile = None, None, None
                    STATE.remove_audit_member(mac)
                    db.record_event("restaurar", mac, "Control cancelado: la IP pertenece a otra MAC")
    if env:
        for record in seen:
            if record.ip == env.gateway_ip and record.mac != env.mac:
                if GUARD.observe(env.gateway_ip, record.mac):
                    db.record_event("arp", record.mac, "La MAC observada del router ha cambiado; revisar gateway")
        STATE.apply_ipv6(read_neighbors(socket.AF_INET6) or [])
        own=STATE.get(env.mac)
        if own:
            own.ipv6=sorted(set(own.ipv6+getattr(env,'ipv6',[])))[:16]


# --------------------------------------------------------------------------- #
# Ciclo de vida
# --------------------------------------------------------------------------- #
def _discover_loop() -> None:
    """Enriquece los dispositivos con nombre/modelo via mDNS y SSDP."""
    first = True
    while not _scan_stop.wait(5 if first else 60):
        first = False
        try:
            identities = discover.discover_all(timeout=4.0)
            env = STATE.env
            _apply_scan(scanner.read_arp_table(env.cidr, env.iface))
            STATE.apply_identity(identities)
        except Exception as exc:
            db.record_event("error", "", f"discover: {exc}")


def _undo_watch(d) -> None:
    """Deshace una medicion sobre un equipo: restaura su ARP, lo saca del
    medidor y limpia su estado. No toca limit/kick (acciones deliberadas)."""
    if HTTP_TRICKS: HTTP_TRICKS.cancel(d.mac,restore=False)
    if CTL:
        CTL.restore(d.mac)
    if METER and d.ip:
        METER.remove(d.ip, owner='control', preserve=bool(CONTINUOUS and CONTINUOUS.enabled))
    d.managed = False
    d.action = "none"
    d.expires_at = None
    d.limit_kbps = None
    d.lab_profile = None
    d.lab_state = None
    STATE.remove_audit_member(d.mac)


def _serialized_control_endpoint(func):
    @wraps(func)
    def wrapped(*args, **kwargs):
        with _control_lock:
            return func(*args, **kwargs)
    return wrapped


def _throttle_new_devices() -> None:
    """Frena a los equipos que aparecen mientras hay una priorizacion activa,
    para mantener la garantia de 'prioriza a uno frenando al resto'."""
    with _control_lock:
        with STATE.lock:
            fresh = [
                d for d in STATE.devices.values()
                if d.online and d.ip and d.action in ('none','observe') and not d.is_self and not d.is_gateway
            ]
        for d in fresh:
            res = CTL.limit(d.ip, d.mac, PRIORITIZE_OTHERS_KBPS)
            if res.get("ok"):
                d.managed = True
                d.action = "throttled"
                d.limit_kbps = PRIORITIZE_OTHERS_KBPS
                if METER:
                    METER.set_identity(d.ip,d.mac)
                    METER.add(d.ip)


def _stop_audit(auto: bool = False) -> int:
    """Detiene la auditoria de consumo deshaciendo todas las mediciones activas."""
    with _control_lock:
        members = STATE.get_audit_members()
        with STATE.lock:
            watched = [
                d for d in STATE.devices.values()
                if d.mac in members and d.action == "watch"
            ]
        for d in watched:
            _undo_watch(d)
        STATE.set_audit(False, 0.0)
        db.record_event("auditar", "", "fin automatico de la medicion" if auto else "fin de la medicion")
        return len(watched)


def _reaper_loop() -> None:
    """Deshace solas las mediciones caducadas para que ningun 'medir' ni
    auditoria quede colgado interceptando la red indefinidamente."""
    while not _scan_stop.wait(REAPER_INTERVAL):
        try:
            now = time.time()
            audit_active, audit_until = STATE.get_audit()
            if audit_active and now >= audit_until:
                _stop_audit(auto=True)
                continue
            _reap_expired(now)
            if audit_active:
                members = STATE.get_audit_members()
                with STATE.lock:
                    any_watch = any(
                        d.mac in members and d.action == "watch"
                        for d in STATE.devices.values()
                    )
                if not any_watch:
                    STATE.set_audit(False, 0.0)
        except Exception as exc:
            db.record_event("error", "", f"reaper: {exc}")


def _reap_expired(now: float | None = None) -> None:
    now = time.time() if now is None else now
    with _control_lock:
        if EXPERIMENTS and EXPERIMENTS.controller is CTL:
            for mac, error in EXPERIMENTS.tick(): db.record_event('error', mac, error)
        if CTL:
            CTL.expire_targets()
        if HTTP_TRICKS and HTTP_TRICKS.controller is CTL:
            HTTP_TRICKS.tick()
            with STATE.lock: devices=list(STATE.devices.values())
            for d in devices:
                if d.action=='http' and (not d.address_current or GUARD.snapshot()['alert'] or GUARD.conflicted(d.ip)):
                    HTTP_TRICKS.cancel(d.mac)
        targets = CTL.status()["victims"] if CTL else {}
        with STATE.lock:
            expired = [d for d in STATE.devices.values()
                       if (d.action == "watch" and d.expires_at and now >= d.expires_at)
                       or (d.action in ("lab","http") and d.mac not in targets)]
        for d in expired:
            _undo_watch(d)
            db.record_event("restaurar", d.mac, f"{d.name} (tiempo terminado)")
        if CONTINUOUS and CONTINUOUS.controller is CTL:
            CONTINUOUS.reconcile()


@asynccontextmanager
async def lifespan(app: FastAPI):
    global MON, CTL, METER, CONTINUOUS, EXPERIMENTS, HTTP_TRICKS
    db.init()
    env = netinfo.detect()
    if env is None:
        raise RuntimeError("No se detecto una interfaz de red activa")
    STATE.set_env(env)
    STATE.load_known()
    MON = HealthMonitor(env.iface, env.gateway_ip)
    MON.start()
    CTL = Controller(env)
    METER = meter.Meter(env.iface, env.mac, history=HISTORY)
    CONTINUOUS = ContinuousMap(STATE, CTL, METER, GUARD)
    EXPERIMENTS = lab.Experiments(CTL)
    HTTP_TRICKS = HTTPTricks(CTL)
    if os.geteuid() == 0:
        CTL.cleanup_on_start()   # borra residuos de una ejecucion anterior abortada
        threading.Thread(target=CTL.ensure_gw_mac, daemon=True).start()
        # El reaper solo tiene sentido con root (deshace mediciones MITM).
        threading.Thread(target=_reaper_loop, daemon=True, name="reaper").start()
    threading.Thread(target=_scan_loop, daemon=True, name="scan").start()
    threading.Thread(target=_discover_loop, daemon=True, name="discover").start()
    db.record_event("inicio", "", f"netnet en {env.iface} {env.cidr}")
    HISTORY.start()
    try:
        yield
    finally:
        _scan_stop.set()
        if CONTINUOUS: CONTINUOUS.pause()
        if EXPERIMENTS: EXPERIMENTS.cancel_all()
        if HTTP_TRICKS: HTTP_TRICKS.close()
        if MON:
            MON.stop()
        if METER:
            METER.clear()
        HISTORY.stop()
        if CTL:
            CTL.stop()   # restaura ARP/pf/forwarding al salir
        scanner._resolver.shutdown(wait=False)
        _rtt_pool.shutdown(wait=False, cancel_futures=True)
        discover.shutdown()


app = FastAPI(title="netnet", lifespan=lifespan)


@app.middleware("http")
async def _no_cache(request: Request, call_next):
    """No-cache y cierre de la API destructiva al equipo local."""
    client_host = request.client.host if request.client else ""
    try:
        is_local = ipaddress.ip_address(client_host).is_loopback
    except ValueError:
        is_local = False
    api_request = request.url.path.startswith("/api/")
    if request.url.path.startswith('/api/domains') and not is_local:
        return JSONResponse({'detail':'El registro de dominios solo se consulta desde este Mac'}, status_code=403)
    if api_request and not is_local and (request.method != "GET" or os.geteuid() == 0):
        return JSONResponse(
            {"detail": "La API de red solo se acepta desde este equipo"},
            status_code=403,
        )
    # Un sitio abierto en otra pestana no debe poder lanzar formularios contra
    # la API local (CSRF). Clientes CLI locales sin Origin siguen permitidos.
    origin = request.headers.get("origin")
    if request.method not in ("GET", "HEAD", "OPTIONS") and origin:
        try:
            origin_host = urllib.parse.urlsplit(origin).netloc.lower()
        except ValueError:
            origin_host = ""
        if not origin_host or origin_host != request.headers.get("host", "").lower():
            return JSONResponse({"detail": "Origen no permitido"}, status_code=403)
    response = await call_next(request)
    path = request.url.path
    if path == "/" or path.startswith("/static"):
        response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    return response


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _require_root() -> None:
    if os.geteuid() != 0:
        raise HTTPException(403, "Esta accion requiere ejecutar netnet con sudo")


def _device_or_404(mac: str):
    dev = STATE.get(mac)
    if dev is None:
        raise HTTPException(404, "Dispositivo no encontrado")
    if not dev.ip:
        raise HTTPException(409, "El dispositivo no tiene IP conocida")
    if dev.is_self:
        raise HTTPException(400, "No puedes aplicar control sobre tu propia maquina")
    if dev.is_gateway:
        raise HTTPException(400, "No apliques control sobre el router")
    if not dev.online:
        raise HTTPException(409, "Confirma que el dispositivo está conectado antes de aplicar control")
    if not dev.address_current or ipaddress.ip_address(dev.ip) not in ipaddress.ip_network(STATE.env.cidr, strict=False):
        raise HTTPException(409, "La asociación IP/MAC ya no pertenece a la red actual")
    if GUARD.snapshot()["alert"]:
        raise HTTPException(409, "Revisa el cambio de MAC del gateway antes de aplicar nuevos controles")
    if GUARD.conflicted(dev.ip):
        raise HTTPException(409, "Hay respuestas de varias MAC para esta IP; comprueba su asociación antes de aplicar controles")
    return dev


def _require_free(dev) -> None:
    if dev.action not in ("none", "observe"):
        raise HTTPException(
            409, "Restaura primero el control activo sobre este dispositivo"
        )


def _require_no_audit() -> None:
    active, _ = STATE.get_audit()
    if active:
        raise HTTPException(409, "Espera a que termine la auditoria de consumo")


# --------------------------------------------------------------------------- #
# WebSocket
# --------------------------------------------------------------------------- #
def _build_payload() -> dict:
    """Refresca salud/consumo y devuelve el snapshot completo. Es sincrono y se
    invoca desde un hilo (asyncio.to_thread) para no bloquear el event loop con
    el I/O de SQLite ni con los locks de estado."""
    global _payload_cache, _payload_cache_at
    now = time.monotonic()
    with _payload_lock:
        if _payload_cache is not None and now - _payload_cache_at < 0.25:
            return _payload_cache
        if MON:
            STATE.health = MON.snapshot()
        if METER:
            STATE.apply_rates(METER.snapshot())
        _payload_cache = STATE.snapshot()
        _payload_cache["arp_guard"] = GUARD.snapshot()
        _payload_cache['domain_history'] = HISTORY.status()
        _payload_cache['continuous'] = CONTINUOUS.snapshot() if CONTINUOUS else {'enabled':False,'watching':0,'eligible':0}
        if EXPERIMENTS:
            for d in _payload_cache['devices']:
                if d['action']=='lab': d['lab_state']=EXPERIMENTS.status(d['mac'])
        _payload_cache_at = now
        return _payload_cache


@app.websocket("/ws")
async def ws(websocket: WebSocket) -> None:
    client_host = websocket.client.host if websocket.client else ""
    try:
        is_local = ipaddress.ip_address(client_host).is_loopback
    except ValueError:
        is_local = False
    origin = websocket.headers.get("origin")
    if origin:
        try:
            same_origin = (
                urllib.parse.urlsplit(origin).netloc.lower()
                == websocket.headers.get("host", "").lower()
            )
        except ValueError:
            same_origin = False
    else:
        same_origin = True
    if not same_origin or (os.geteuid() == 0 and not is_local):
        await websocket.close(code=1008)
        return
    await websocket.accept()
    try:
        while True:
            payload = await asyncio.to_thread(_build_payload)
            await websocket.send_json(payload)
            await asyncio.sleep(1.0)
    except (WebSocketDisconnect, RuntimeError):
        pass


# --------------------------------------------------------------------------- #
# API REST
# --------------------------------------------------------------------------- #
@app.get("/api/snapshot")
def api_snapshot() -> dict:
    return _build_payload()


@app.post("/api/scan")
def api_scan() -> dict:
    global _last_manual_scan
    _require_no_audit()
    now = time.monotonic()
    if now - _last_manual_scan < SCAN_COOLDOWN:
        raise HTTPException(429, "Espera unos segundos antes de repetir el escaneo")
    if not _network_scan_lock.acquire(blocking=False):
        raise HTTPException(409, "Ya hay un escaneo de red en curso")
    try:
        seen = scanner.scan(STATE.env.cidr, STATE.env.iface, STATE.env.ip)
        _last_manual_scan = time.monotonic()
    finally:
        _network_scan_lock.release()
    _apply_scan(seen)
    return {"ok": True, "seen": len(seen)}


@app.post("/api/device/{mac}/alias")
def api_alias(mac: str, alias: str = Body(..., embed=True)) -> dict:
    if STATE.get(mac) is None:
        raise HTTPException(404, "Dispositivo no encontrado")
    alias = alias.strip()
    if len(alias) > 80:
        raise HTTPException(422, "El alias no puede superar 80 caracteres")
    db.set_alias(mac, alias)
    dev = STATE.get(mac)
    if dev:
        dev.alias = alias or None
    return {"ok": True}


@app.post("/api/device/{mac}/trust")
def api_trust(mac: str, trusted: bool = Body(..., embed=True)) -> dict:
    if STATE.get(mac) is None:
        raise HTTPException(404, "Dispositivo no encontrado")
    db.set_trusted(mac, trusted)
    dev = STATE.get(mac)
    if dev:
        dev.trusted = trusted
        db.record_event("aprobar" if trusted else "revisar", mac, dev.name)
    return {"ok": True}


@app.post("/api/device/{mac}/wake")
def api_wake(mac: str) -> dict:
    dev = STATE.get(mac)
    if dev is None:
        raise HTTPException(404, "Dispositivo no encontrado")
    if not scanner.valid_mac(mac) or dev.is_gateway or dev.is_self:
        raise HTTPException(400, "Selecciona la MAC de un equipo que admita Wake-on-LAN")
    network = ipaddress.ip_network(STATE.env.cidr, strict=False)
    if not dev.ip or ipaddress.ip_address(dev.ip) not in network:
        raise HTTPException(409, "El dispositivo no pertenece a la subred actual")
    try:
        wake.send(mac, STATE.env.ip, str(network.broadcast_address))
    except OSError as exc:
        raise HTTPException(409, f"No se pudo enviar Wake-on-LAN: {exc}") from exc
    db.record_event("despertar", mac, f"Paquete Wake-on-LAN enviado a {dev.name}")
    return {"ok": True, "detail": "Paquete enviado; el equipo debe tener Wake-on-LAN activado"}


@app.post("/api/device/{mac}/kick")
@_serialized_control_endpoint
def api_kick(mac: str) -> dict:
    _require_root()
    dev = _device_or_404(mac)
    _require_free(dev)
    res = CTL.kick(dev.ip, dev.mac)
    if res.get("ok"):
        dev.managed = True
        dev.action = "kick"
        dev.limit_kbps = None
        db.record_event("kick", mac, dev.name)
    return res


@app.get("/api/lab/profiles")
def api_lab_profiles() -> dict:
    return {"profiles": [{"id": key, **value} for key, value in lab.PROFILES.items()],
            "min_seconds": 5, "max_seconds": 120}


def _engines():
    global CONTINUOUS, EXPERIMENTS
    if not CTL or not METER: raise HTTPException(503, 'Netnet todavía está arrancando')
    if CONTINUOUS is None or CONTINUOUS.controller is not CTL:
        CONTINUOUS=ContinuousMap(STATE,CTL,METER,GUARD)
    if EXPERIMENTS is None or EXPERIMENTS.controller is not CTL:
        EXPERIMENTS=lab.Experiments(CTL)


@app.post('/api/connections/start')
@_serialized_control_endpoint
def api_connections_start():
    _require_root(); _require_no_audit(); _engines()
    CONTINUOUS.start(); CONTINUOUS.reconcile()
    db.record_event('mapa','','Observación continua iniciada')
    return {'ok':True, 'continuous':CONTINUOUS.snapshot()}


@app.post('/api/connections/pause')
@_serialized_control_endpoint
def api_connections_pause():
    _require_root()
    if CONTINUOUS: CONTINUOUS.pause()
    db.record_event('mapa','','Observación continua pausada')
    return {'ok':True}


@app.get('/api/connections')
def api_connections(domain: str='', device: str='', protocol: str='', limit: int=200, offset: int=0):
    data=METER.map_snapshot(domain[:253],device[:80],protocol[:8],max(1,min(500,limit)),max(0,offset)) if METER else {'flows':[],'total':0}
    with STATE.lock: names={d.mac:d.name for d in STATE.devices.values()}
    for row in data['flows']: row['device_name']=names.get(row['device_mac'],row['device_ip'])
    data['continuous']=CONTINUOUS.snapshot() if CONTINUOUS else {'enabled':False}
    return data


@app.get('/api/domains')
def api_domains(domain: str='', device: str='', protocol: str='', evidence: str='', limit: int=200, offset: int=0):
    HISTORY.flush()
    data = db.list_domains(domain[:253],device[:80],protocol[:8],evidence[:16],max(1,min(500,limit)),max(0,offset))
    with STATE.lock: names={d.mac:d.name for d in STATE.devices.values()}
    for row in data['domains']: row['device_name']=names.get(row['mac'],row['device_name'])
    data['history'] = HISTORY.status()
    return data


@app.delete('/api/domains')
def api_domains_clear(device: str=''):
    if device and not re.fullmatch(r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}',device):
        raise HTTPException(400,'Selecciona un dispositivo válido')
    return {'ok':True, 'deleted':HISTORY.clear(device)}


@app.post("/api/guard/accept")
@_serialized_control_endpoint
def api_guard_accept() -> dict:
    guard = GUARD.snapshot()
    if CTL and CTL.status()["victims"]:
        raise HTTPException(409, "Libera los controles antes de aceptar un gateway distinto")
    GUARD.accept()
    if CTL:
        CTL.gw_mac = guard["observed"]
    db.record_event("arp", guard["observed"] or "", "Referencia del gateway actualizada por el usuario")
    return {"ok": True}


@app.post("/api/device/{mac}/lab")
@_serialized_control_endpoint
def api_lab(mac: str, profile: str = Body(...), seconds: int = Body(30), steps: list[dict] | None = Body(None)) -> dict:
    _require_root()
    _require_no_audit()
    dev = _device_or_404(mac)
    _require_free(dev)
    if profile not in lab.PROFILES or not 5 <= seconds <= 120:
        raise HTTPException(422, "Elige un perfil válido y una duración de 5 a 120 segundos")
    global EXPERIMENTS
    if EXPERIMENTS is None or EXPERIMENTS.controller is not CTL: EXPERIMENTS=lab.Experiments(CTL)
    try: res=EXPERIMENTS.start(dev,profile,seconds,steps if isinstance(steps,list) else None)
    except ValueError as exc: raise HTTPException(422,str(exc)) from exc
    except RuntimeError as exc: raise HTTPException(409,str(exc)) from exc
    dev.managed, dev.action, dev.lab_profile = True, "lab", profile
    dev.expires_at = time.time() + seconds
    dev.limit_kbps = lab.PROFILES[profile].get("kbps") or None
    db.record_event("laboratorio", mac, f"{dev.name}: {lab.PROFILES[profile]['name']} ({seconds}s)")
    return {"ok": True, "expires_at": dev.expires_at, "seconds": seconds}


@app.get("/api/device/{mac}/flows")
def api_flows(mac: str) -> dict:
    dev = STATE.get(mac)
    if dev is None:
        raise HTTPException(404, "Dispositivo no encontrado")
    measured = bool(METER and dev.ip in METER.snapshot())
    return {"measuring": measured, "flows": METER.snapshot_flows(dev.ip) if measured else [],
            "expires_at": dev.expires_at,
            "detail": METER.capture_error if METER and METER.capture_error else
                      "Metadatos de los últimos 120 s; solo tráfico que pasa por este Mac"}


@app.post('/api/device/{mac}/http-trick')
@_serialized_control_endpoint
def api_http_trick(mac: str, mode: str=Body(...), url: str=Body(''), seconds: int=Body(30), image: str | None=Body(None)):
    _require_root();_require_no_audit()
    dev=_device_or_404(mac);_require_free(dev)
    global HTTP_TRICKS
    if HTTP_TRICKS is None or HTTP_TRICKS.controller is not CTL:HTTP_TRICKS=HTTPTricks(CTL)
    try:result=HTTP_TRICKS.start(dev,mode,url,seconds,image)
    except ValueError as exc:raise HTTPException(422,str(exc)) from exc
    except (RuntimeError,OSError) as exc:raise HTTPException(409,str(exc)) from exc
    dev.action='http';dev.managed=True;dev.expires_at=result['expires_at']
    dev.lab_profile='http_'+mode
    db.record_event('http',mac,f'{dev.name}: '+('redirección HTTP' if mode=='redirect' else 'imágenes HTTP')+f' ({seconds}s)')
    return result


@app.post("/api/device/{mac}/limit")
@_serialized_control_endpoint
def api_limit(mac: str, kbps: int = Body(..., embed=True)) -> dict:
    _require_root()
    dev = _device_or_404(mac)
    _require_free(dev)
    kbps = max(64, min(int(kbps), 1_000_000))
    res = CTL.limit(dev.ip, dev.mac, kbps)
    if res.get("ok"):
        dev.managed = True
        dev.action = "limit"
        dev.limit_kbps = kbps
        if METER:
            METER.set_identity(dev.ip,dev.mac)
            METER.add(dev.ip)
        db.record_event("limit", mac, f"{dev.name} -> {kbps} kbps")
    else:
        raise HTTPException(409, res.get("error", "No se pudo limitar"))
    return res


@app.post("/api/device/{mac}/watch")
@_serialized_control_endpoint
def api_watch(mac: str) -> dict:
    """Intercepta el equipo solo para medir su consumo (sin limitarlo)."""
    _require_root()
    dev = _device_or_404(mac)
    _require_free(dev)
    res = CTL.watch(dev.ip, dev.mac)
    if res.get("ok"):
        dev.managed = True
        dev.action = "watch"
        dev.expires_at = time.time() + WATCH_TTL
        if METER:
            METER.set_identity(dev.ip,dev.mac)
            if METER.add(dev.ip) is False:
                _undo_watch(dev)
                raise HTTPException(409, "No se pudo iniciar la captura; dispositivo restaurado")
        db.record_event("medir", mac, dev.name)
    else:
        raise HTTPException(409, res.get("error", "No se pudo medir"))
    return res


@app.post("/api/device/{mac}/prioritize")
@_serialized_control_endpoint
def api_prioritize(mac: str) -> dict:
    _require_root()
    target = _device_or_404(mac)
    _require_free(target)
    with STATE.lock:
        if any(d.action == "prioritize" for d in STATE.devices.values()):
            raise HTTPException(409, "Ya hay un dispositivo priorizado")
        # Solo frena a los que estan libres: no pisa watch/limit/kick ya activos.
        others = [
            d for d in STATE.devices.values()
            if d.online and d.ip and not d.is_self and not d.is_gateway and d.mac != mac
            and d.action in ('none','observe')
        ]
    throttled = 0
    for o in others:
        res = CTL.limit(o.ip, o.mac, PRIORITIZE_OTHERS_KBPS)
        if res.get("ok"):
            o.managed = True
            o.action = "throttled"
            o.limit_kbps = PRIORITIZE_OTHERS_KBPS
            if METER:
                METER.set_identity(o.ip,o.mac)
                METER.add(o.ip)
            throttled += 1
    target.managed = True
    target.action = "prioritize"
    db.record_event("prioridad", mac, f"{target.name} (otros {throttled})")
    return {"ok": True, "throttled": throttled}


@app.post("/api/device/{mac}/restore")
@_serialized_control_endpoint
def api_restore(mac: str) -> dict:
    _require_root()
    dev = STATE.get(mac)
    if dev is None:
        raise HTTPException(404, "Dispositivo no encontrado")
    if EXPERIMENTS: EXPERIMENTS.cancel(mac)
    if HTTP_TRICKS: HTTP_TRICKS.cancel(mac,restore=False)
    # Si era prioritario, liberamos tambien a los que estaban frenados.
    if dev.action == "prioritize":
        with STATE.lock:
            throttled = [d for d in STATE.devices.values() if d.action == "throttled"]
        for d in throttled:
            CTL.restore(d.mac)
            if METER and d.ip:
                METER.remove(d.ip, owner='control', preserve=bool(CONTINUOUS and CONTINUOUS.enabled))
            d.managed = False
            d.action = "none"
            d.limit_kbps = None
            d.expires_at = None
    CTL.restore(dev.mac)
    if METER and dev.ip:
        METER.remove(dev.ip, owner='control', preserve=bool(CONTINUOUS and CONTINUOUS.enabled))
    dev.managed = False
    dev.action = "none"
    dev.limit_kbps = None
    dev.expires_at = None
    dev.lab_profile = None
    dev.lab_state = None
    STATE.remove_audit_member(mac)
    db.record_event("restaurar", mac, dev.name)
    return {"ok": True}


@app.post("/api/panic")
@_serialized_control_endpoint
def api_panic() -> dict:
    _require_root()
    if CONTINUOUS: CONTINUOUS.pause()
    if EXPERIMENTS: EXPERIMENTS.cancel_all()
    if HTTP_TRICKS: HTTP_TRICKS.cancel_all()
    res = CTL.panic()
    if METER:
        METER.clear()
    with STATE.lock:
        for d in STATE.devices.values():
            d.managed = False
            d.action = "none"
            d.limit_kbps = None
            d.expires_at = None
            d.lab_profile = None
            d.rx_bps = None
            d.tx_bps = None
            d.rx_total = None
            d.tx_total = None
    STATE.set_audit(False)
    db.record_event("panico", "", "Todo restaurado")
    return res


@app.post("/api/audit/start")
@_serialized_control_endpoint
def api_audit_start() -> dict:
    """Mide el consumo de toda la red interceptando a los equipos online.

    Intrusivo: pone a todos los equipos en MITM temporalmente. Usar para una
    foto rapida de quien consume mas, y parar con /api/audit/stop.
    """
    _require_root()
    if CONTINUOUS and CONTINUOUS.enabled:
        raise HTTPException(409, 'El mapa continuo ya mide la red; páusalo para iniciar una auditoría temporal')
    if not _audit_lock.acquire(blocking=False):
        raise HTTPException(409, "La auditoria ya esta cambiando de estado")
    try:
        active, _ = STATE.get_audit()
        if active:
            raise HTTPException(409, "Ya hay una auditoria de consumo en curso")
        with STATE.lock:
            eligible = sorted(
                (
                    d for d in STATE.devices.values()
                    if d.online and d.ip and not d.is_self and not d.is_gateway
                    and d.action == "none"
                ),
                key=lambda d: d.last_seen,
                reverse=True,
            )
        targets = eligible[:AUDIT_MAX_DEVICES]
        expire = time.time() + AUDIT_TTL
        members: set[str] = set()
        for d in targets:
            # `immediate=False` deja que Controller reparta los anuncios ARP con
            # un presupuesto fijo, evitando una rafaga proporcional a la red.
            if CTL.watch(d.ip, d.mac, immediate=False).get("ok"):
                d.managed = True
                d.action = "watch"
                d.expires_at = expire
                if METER:
                    METER.set_identity(d.ip,d.mac)
                    METER.add(d.ip)
                members.add(d.mac)
        STATE.set_audit(bool(members), expire if members else 0.0, members)
        skipped = max(0, len(eligible) - len(targets))
        db.record_event(
            "auditar", "",
            f"midiendo consumo de {len(members)} equipos"
            + (f"; {skipped} omitidos por limite de seguridad" if skipped else ""),
        )
        return {
            "ok": True,
            "watching": len(members),
            "skipped": skipped,
            "ttl": int(AUDIT_TTL),
        }
    finally:
        _audit_lock.release()


@app.post("/api/audit/stop")
@_serialized_control_endpoint
def api_audit_stop() -> dict:
    _require_root()
    with _audit_lock:
        stopped = _stop_audit(auto=False)
    return {"ok": True, "stopped": stopped}


@app.post("/api/device/{mac}/scanports")
def api_scanports(mac: str) -> dict:
    _require_no_audit()
    dev = STATE.get(mac)
    if dev is None or not (dev.ip or dev.ipv6):
        raise HTTPException(404, "Dispositivo no encontrado")
    if not dev.online or not dev.address_current:
        raise HTTPException(409, "Confirma primero la presencia de este dispositivo")
    target_ip = dev.ip or dev.ipv6[0]
    scoped_ip = target_ip+('%'+STATE.env.iface if ':' in target_ip and ipaddress.ip_address(target_ip).is_link_local else '')
    now = time.monotonic()
    cache_key = f"{dev.mac}@{target_ip}"
    with _port_scan_cache_lock:
        cached = _port_scan_cache.get(cache_key)
    if cached and now - cached[0] < 60.0:
        open_ports = [dict(port) for port in cached[1]]
    else:
        if not _port_scan_slots.acquire(blocking=False):
            raise HTTPException(409, "Ya hay demasiados escaneos de puertos en curso")
        try:
            open_ports = _scan_ports(scoped_ip)
        finally:
            _port_scan_slots.release()
        with _port_scan_cache_lock:
            for key, value in list(_port_scan_cache.items()):
                if now - value[0] >= 60:
                    del _port_scan_cache[key]
            _port_scan_cache[cache_key] = (time.monotonic(), open_ports)
    if (dev.ip != target_ip and target_ip not in dev.ipv6) or not dev.address_current:
        raise HTTPException(409, "La IP cambió durante el escaneo; repítelo")
    dev.open_ports = open_ports
    risky = [p for p in open_ports if p["port"] in RISKY_PORTS]
    return {"ok": True, "ports": open_ports, "risky": risky}


@app.post('/api/device/{mac}/detective')
def api_detective(mac: str):
    _require_no_audit()
    dev=STATE.get(mac)
    if dev is None or not dev.online: raise HTTPException(409,'Confirma primero la presencia del dispositivo')
    ip=dev.ip or (dev.ipv6[0] if dev.ipv6 else '')
    if not ip: raise HTTPException(409,'Falta una dirección del dispositivo')
    key=(mac,ip);cached=_recon_cache.get(key)
    if cached and time.monotonic()-cached[0]<60: return cached[1]
    if not _recon_slots.acquire(False): raise HTTPException(409,'Ya hay dos investigaciones en curso')
    try:
        target=ip+('%'+STATE.env.iface if ':' in ip and ipaddress.ip_address(ip).is_link_local else '')
        ports=_scan_ports(target)
        result=recon.inspect(ip,ports,STATE.env.iface)
        if dev.ip!=ip and ip not in dev.ipv6: raise HTTPException(409,'La dirección cambió durante la investigación')
        dev.recon=result;dev.open_ports=ports
        if result['product_hints'] and not dev.model:
            dev.model=result['product_hints'][0];dev.model_source='Servicios inspeccionados (indicio)'
        for old, value in list(_recon_cache.items()):
            if time.monotonic()-value[0]>60: _recon_cache.pop(old,None)
        _recon_cache[key]=(time.monotonic(),result)
        return result
    finally: _recon_slots.release()


@app.post("/api/speedtest")
async def api_speedtest() -> dict:
    _require_no_audit()
    if _speedtest_lock.locked():
        return {"ok": False, "error": "Ya hay un test de velocidad en curso"}
    async with _speedtest_lock:
        return await asyncio.to_thread(_speedtest)


# --------------------------------------------------------------------------- #
# Utilidades sincronas
# --------------------------------------------------------------------------- #
def _scan_ports(ip: str, timeout: float = 0.4) -> list[dict]:
    import concurrent.futures

    def check(port: int):
        with socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            try:
                if s.connect_ex((ip, port)) == 0:
                    return {"port": port, "service": COMMON_PORTS.get(port, "?")}
            except OSError:
                return None
        return None

    out = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as ex:
        for r in ex.map(check, COMMON_PORTS.keys()):
            if r:
                out.append(r)
    return sorted(out, key=lambda d: d["port"])


def _speedtest_request(size: int) -> tuple[int, float, float]:
    """Devuelve bytes, duracion y tiempo al primer byte de una descarga."""
    nonce = uuid.uuid4().hex
    url = f"https://speed.cloudflare.com/__down?bytes={size}&cache={nonce}"
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "netnet/1.0",
            "Accept-Encoding": "identity",
            "Cache-Control": "no-cache",
        },
    )
    started = time.monotonic()
    total = 0
    with urllib.request.urlopen(req, timeout=15) as resp:
        first_byte_at = None
        while True:
            chunk = resp.read(256 * 1024)
            if not chunk:
                break
            if first_byte_at is None:
                first_byte_at = time.monotonic()
            total += len(chunk)
    ended = time.monotonic()
    if total != size:
        raise OSError(f"respuesta incompleta ({total} de {size} bytes)")
    ttfb = (first_byte_at or ended) - started
    return total, max(1e-3, ended - started), max(0.0, ttfb)


def _percentile(values: list[float], q: float) -> float:
    ordered = sorted(values)
    if not ordered:
        raise ValueError("sin muestras")
    index = max(0, min(len(ordered) - 1, math.ceil(q * len(ordered)) - 1))
    return ordered[index]


def _speedtest() -> dict:
    """Speedtest adaptativo inspirado en la rampa oficial de Cloudflare."""
    sizes = (
        0, 0, 0, 0, 0,
        100_000, 100_000,
        1_000_000, 1_000_000,
        10_000_000, 10_000_000,
        25_000_000, 25_000_000,
        100_000_000, 100_000_000,
    )
    started = time.monotonic()
    total = 0
    latency_samples: list[float] = []
    bandwidth_samples: list[float] = []
    errors: list[str] = []
    last_size = None
    try:
        for size in sizes:
            if time.monotonic() - started > 25 or total >= 250_000_000:
                break
            try:
                n, elapsed, ttfb = _speedtest_request(size)
            except Exception as exc:
                errors.append(str(exc))
                continue
            if size == 0:
                latency_samples.append(ttfb * 1000)
                continue
            total += n
            bandwidth_samples.append((n * 8) / elapsed)
            if last_size == size and elapsed >= 1.0:
                break
            last_size = size

        if not bandwidth_samples:
            raise OSError(errors[-1] if errors else "no se obtuvo ninguna muestra")
        bps = _percentile(bandwidth_samples, 0.9)
        latency = statistics.median(latency_samples) if latency_samples else None
        return {
            "ok": True,
            "down_mbps": round(bps / 1_000_000, 1),
            "bytes": total,
            "seconds": round(time.monotonic() - started, 2),
            "latency_ms": round(latency, 1) if latency is not None else None,
            "samples": len(bandwidth_samples),
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


# --------------------------------------------------------------------------- #
# Frontend estatico
# --------------------------------------------------------------------------- #
@app.get("/")
def index() -> FileResponse:
    return FileResponse(os.path.join(FRONTEND, "index.html"))


@app.get("/health")
def health() -> JSONResponse:
    return JSONResponse({"ok": True, "root": os.geteuid() == 0})


app.mount("/static", StaticFiles(directory=FRONTEND), name="static")

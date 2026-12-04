"""Observación continua con propiedad separada de los controles individuales."""
from __future__ import annotations
import threading
import time


class ContinuousMap:
    def __init__(self, state, controller, meter, guard):
        self.state,self.controller,self.meter,self.guard=state,controller,meter,guard
        self.enabled=False;self.started_at=None;self.error=None
        self.members={}  # MAC -> conjunto de IP que captura este modo
        self.lock=threading.RLock(); self.next_admission=0.
        self.failures={}

    def start(self):
        with self.lock:
            self.enabled=True;self.error=None;self.started_at=time.time()
            self.next_admission=0.;self.failures.clear()

    def pause(self):
        with self.lock:
            self.enabled=False
            for mac in list(self.members): self._release(mac)
            self.error=None

    def _release(self, mac):
        addresses=self.members.pop(mac,set())
        dev=self.state.get(mac)
        if dev and dev.action=='observe':
            self.controller.restore(mac)
            dev.managed=False;dev.action='none';dev.expires_at=None
        if dev: dev.observing=False
        for ip in addresses: self.meter.remove(ip,owner='continuous',preserve=True)

    def reconcile(self):
        with self.lock:
            if not self.enabled: return
            failure=getattr(getattr(self.meter,'_sniffer',None),'exception',None)
            if failure:
                self.pause();self.error='Captura detenida: '+str(failure)
                return
            with self.state.lock:
                devices=list(self.state.devices.values())
            bymac={d.mac:d for d in devices}
            for mac in list(self.members):
                d=bymac.get(mac)
                if (not d or (not d.online and not d.is_self and bool(d.ip)) or (d.ip and not d.address_current)
                    or (not d.is_self and not d.is_gateway and (self.guard.snapshot()['alert'] or self.guard.conflicted(d.ip)))):
                    self._release(mac)
            victims=self.controller.status()['victims']
            self.error=self.meter.capture_error
            for d in devices:
                if not (d.online or d.is_self or (not d.ip and d.ipv6)) or (d.ip and not d.address_current): continue
                # Gateway y Mac: captura pasiva; nunca se envenenan sus propias rutas.
                passive=d.is_self or d.is_gateway or not d.ip
                if not passive and self.guard.snapshot()['alert']: continue
                if not passive and getattr(self.guard,'conflicted',lambda ip:False)(d.ip): continue
                now=time.monotonic()
                if self.failures.get(d.mac,0)>now: continue
                if not passive and d.action in ('none','observe') and d.mac not in victims:
                    if now<self.next_admission: continue
                    self.next_admission=now+.25
                    result=self.controller.watch(d.ip,d.mac,immediate=False)
                    if not result.get('ok'):
                        self.error=result.get('error','No se pudo observar el equipo')
                        self.failures[d.mac]=now+15;continue
                    d.managed=True;d.action='observe';d.expires_at=None
                addresses=set(d.ipv6+([d.ip] if d.ip else []))
                # Un corte deliberado no se sobrescribe; conserva captura pasiva.
                previous=self.members.get(d.mac,set())
                successful=set()
                for ip in addresses:
                    self.meter.set_identity(ip,d.mac)
                    if ip in previous or self.meter.add(ip,owner='continuous'): successful.add(ip)
                    else: self.error=self.meter.capture_error or 'Captura no disponible'
                for ip in previous-successful: self.meter.remove(ip,owner='continuous',preserve=True)
                if successful:
                    self.members[d.mac]=successful;d.observing=True
                elif d.action=='observe':
                    self.controller.restore(d.mac);d.action='none';d.managed=False
                    self.failures[d.mac]=now+15
            # Las respuestas reales mantienen presencia sin pings extra.
            with self.meter.lock: seen=dict(self.meter.seen)
            with self.state.lock:
                for d in devices:
                    for ip in [d.ip]+d.ipv6:
                        record=seen.get(ip)
                        if record and record[0]==d.mac and record[1]>d.last_seen:
                            d.last_seen=record[1];d.online=True

    def snapshot(self):
        with self.lock:
            with self.state.lock: devices=list(self.state.devices.values())
            eligible=[d for d in devices if d.online and not d.is_self and not d.is_gateway and d.ip and d.address_current]
            watching=sum(d.mac in self.members for d in eligible)
            return {'enabled':self.enabled,'started_at':self.started_at,'watching':watching,
                    'eligible':len(eligible),'captured_devices':len(self.members),'pending':max(0,len(eligible)-watching),
                    'error':self.error,'ipv4':'ARP continuo sobre los equipos disponibles',
                    'ipv6':'Pasivo: solo tráfico visible en esta interfaz',
                    'retention_seconds':900,'expires_at':None}

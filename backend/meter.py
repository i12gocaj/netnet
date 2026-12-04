"""Captura compartida de metadatos IPv4/IPv6; sin almacenar payloads en disco."""
from __future__ import annotations
import ipaddress
import threading
import time
from backend.domains import DomainHints

FLOW_TTL = 900
MAX_FLOWS_PER_DEVICE = 128


class Meter:
    def __init__(self, iface: str, local_mac: str = '', history=None):
        self.iface, self.local_mac = iface, local_mac.lower()
        self.history = history
        self.lock = threading.RLock()
        self.lifecycle_lock = threading.RLock()
        self.active = set()
        self._owners = {}
        self._identities = {}
        self.local_addresses = set()
        self._flows = {}
        self._acc, self._total, self.rates = {}, {}, {}
        self.hints = DomainHints()
        self._sniffer = None
        self._rate_thread = None
        self._stop = threading.Event()
        self._last_t = time.time()
        self.capture_error = None
        self.seen = {}  # IP -> (MAC origen observada, instante), hasta 2048 entradas

    @property
    def _factor(self):
        return 1 if self.local_mac else 2

    def set_identity(self, ip, mac):
        with self.lock:
            previous = self._identities.get(ip)
            if previous and previous != mac:
                self._flows.pop(ip, None); self._total.pop(ip, None); self._acc.pop(ip, None)
                self.hints.forget(ip)
            self._identities[ip] = mac
            if mac == self.local_mac: self.local_addresses.add(ip)
            else: self.local_addresses.discard(ip)

    def add(self, ip: str, owner: str = 'control') -> bool:
        with self.lifecycle_lock:
            with self.lock:
                self._owners.setdefault(ip,set()).add(owner)
                self.active.add(ip); self._total.setdefault(ip,[0,0])
                start = self._sniffer is None
            if start and not self._start_sniffer():
                self.remove(ip, owner=owner, preserve=True)
                return False
            return True

    def remove(self, ip: str, owner: str | None = None, preserve: bool = False):
        with self.lifecycle_lock:
            with self.lock:
                if owner:
                    self._owners.get(ip,set()).discard(owner)
                    if self._owners.get(ip): return
                self._owners.pop(ip,None); self.active.discard(ip)
                self.rates.pop(ip,None); self._acc.pop(ip,None)
                if not preserve:
                    self._total.pop(ip,None); self._flows.pop(ip,None); self.hints.forget(ip)
                empty = not self.active
            if empty: self._stop_sniffer()

    def retarget(self, old_ip, new_ip):
        if not old_ip or not new_ip or old_ip == new_ip: return
        with self.lock:
            if old_ip not in self.active: return
            self.active.discard(old_ip); self.active.add(new_ip)
            for table in (self._acc,self._total,self.rates,self._flows,self._owners,self._identities):
                if old_ip in table: table[new_ip] = table.pop(old_ip)
            for row in self._flows.get(new_ip,{}).values(): row['device_ip'] = new_ip
            self.hints.forget(old_ip)

    def clear(self):
        with self.lifecycle_lock:
            with self.lock:
                self.active.clear(); self._owners.clear(); self.rates.clear()
                self._acc.clear(); self._total.clear(); self._flows.clear(); self.seen.clear()
                self.hints.clear()
            self._stop_sniffer()

    def snapshot(self):
        with self.lock:
            return {ip: dict(self.rates.get(ip) or {'rx_bps':0.,'tx_bps':0.},
                             rx_total=self._total.get(ip,[0,0])[0]/self._factor,
                             tx_total=self._total.get(ip,[0,0])[1]/self._factor) for ip in self.active}

    def snapshot_flows(self, ip: str, limit=50):
        with self.lock:
            flows = self._flows.get(ip,{})
            now = time.time()
            for key in list(flows):
                if now - flows[key]['last_seen'] > FLOW_TTL: flows.pop(key,None)
            out = []
            for row in flows.values():
                domains, source, confidence = self.hints.lookup(ip,row['remote_ip'],row['local_port'],row['port'],row['protocol'])
                out.append(dict(row, bytes=row['bytes']/self._factor, domains=domains,
                                domain_source=source, domain_confidence=confidence))
            return sorted(out,key=lambda r:r['last_seen'],reverse=True)[:limit]

    def map_snapshot(self, domain='', device='', protocol='', limit=200, offset=0):
        with self.lock:
            addresses = list(self._flows)
        rows = [r for ip in addresses for r in self.snapshot_flows(ip, MAX_FLOWS_PER_DEVICE)]
        with self.lock:
            for ip in addresses:
                if not self._flows.get(ip) and ip not in self.active:
                    self._flows.pop(ip,None);self._total.pop(ip,None);self._identities.pop(ip,None)
                    self.hints.forget(ip)
        if domain:
            q = domain.strip().lower().rstrip('.')
            rows = [r for r in rows if any(q in name for name in r['domains'])]
        if device: rows = [r for r in rows if r['device_mac'] == device or r['device_ip'] == device]
        if protocol: rows = [r for r in rows if r['protocol'] == protocol.upper()]
        rows.sort(key=lambda r:r['last_seen'],reverse=True)
        return {'flows':rows[offset:offset+limit], 'total':len(rows), 'offset':offset,
                'limit':limit, 'retention_seconds':FLOW_TTL,
                'domain_flows':sum(bool(r['domains']) for r in rows),
                'capture_error':self.capture_error}

    def _on_pkt(self, pkt):
        try:
            from scapy.layers.inet import IP,TCP,UDP
            from scapy.layers.inet6 import IPv6
            from scapy.layers.l2 import Ether
            layer = pkt[IP] if IP in pkt else pkt[IPv6] if IPv6 in pkt else None
            if layer is None: return
            src,dst = layer.src,layer.dst
            transport = pkt[TCP] if TCP in pkt else pkt[UDP] if UDP in pkt else None
            protocol = 'TCP' if TCP in pkt else 'UDP' if UDP in pkt else 'IP'
            sport,dport = (int(transport.sport),int(transport.dport)) if transport else (0,0)
            with self.lock:
                if self.local_mac and Ether in pkt and pkt[Ether].src.lower() == self.local_mac and src not in self.local_addresses:
                    return
                active = {ip for ip in (src,dst) if ip in self.active}
            if not active: return
            payload = b''
            if transport and (sport == 53 or dport in (53,80,8080,443,8443)):
                payload=(getattr(transport.payload,'original',b'') or getattr(transport.payload,'load',b''))[:32768]
            if transport and (sport == 53 or dport == 53):
                self.hints.dns(src,dst,sport,dport,payload,protocol)
            if protocol == 'TCP' and src in active:
                self.hints.tcp((src,dst,sport,dport,protocol),int(transport.seq),payload,
                               reset=bool(int(transport.flags)&2))
            now,n = time.time(),len(pkt)
            with self.lock:
                if Ether in pkt and src in active:
                    self.seen[src] = (pkt[Ether].src.lower(),now)
                    if len(self.seen)>2048: self.seen.pop(next(iter(self.seen)))
                for target,direction,remote,port,local_port in ((src,'subida',dst,dport,sport),(dst,'bajada',src,sport,dport)):
                    if target not in self.active: continue
                    i = 1 if direction == 'subida' else 0
                    self._acc.setdefault(target,[0,0])[i] += n
                    self._total.setdefault(target,[0,0])[i] += n
                    flows = self._flows.setdefault(target,{})
                    key = (direction,remote,port,protocol,local_port)
                    if key not in flows and len(flows)>=MAX_FLOWS_PER_DEVICE:
                        flows.pop(min(flows,key=lambda k:flows[k]['last_seen']),None)
                    row = flows.setdefault(key,dict(device_ip=target, device_mac=self._identities.get(target,''),
                        direction=direction,remote_ip=remote,port=port,local_port=local_port,
                        protocol=protocol,ip_version=ipaddress.ip_address(target).version,bytes=0))
                    row['bytes'] += n; row['last_seen'] = now
                    if self.history and target==src and (Ether not in pkt or pkt[Ether].src.lower()==row['device_mac']):
                        names, source, _ = self.hints.lookup(target,remote,local_port,port,protocol)
                        if names:
                            self.history.record(row['device_mac'],names,source,protocol,now)
        except Exception:
            # Un paquete malformado no puede matar el hilo BPF.
            return

    def _start_sniffer(self):
        try:
            from scapy.all import AsyncSniffer
            ready=threading.Event(); self._stop.clear(); self._last_t=time.time()
            self._sniffer=AsyncSniffer(iface=self.iface,filter='ip or ip6',prn=self._on_pkt,
                store=False,started_callback=ready.set)
            self._sniffer.start()
            if not ready.wait(2): raise RuntimeError(str(self._sniffer.exception or 'La captura no ha arrancado'))
            self.capture_error=None
        except Exception as exc:
            self.capture_error=str(exc)
            if self._sniffer:
                try: self._sniffer.stop(join=False)
                except Exception: pass
            self._sniffer=None
            return False
        if not self._rate_thread or not self._rate_thread.is_alive():
            self._rate_thread=threading.Thread(target=self._rate_loop,daemon=True,name='meter');self._rate_thread.start()
        return True

    def _stop_sniffer(self):
        self._stop.set(); sn=self._sniffer;self._sniffer=None
        self.hints.clear_buffers()
        if sn:
            try: sn.stop()
            except Exception: pass
        if self._rate_thread and self._rate_thread is not threading.current_thread():
            self._rate_thread.join(timeout=1.5)
        self._rate_thread=None
        if self.history: self.history.flush()

    def _rate_loop(self):
        while not self._stop.wait(1):
            now=time.time()
            with self.lock:
                self.hints.prune_buffers()
                dt=max(.001,now-self._last_t);self._last_t=now
                for ip in self.active:
                    rx,tx=self._acc.get(ip,[0,0]);self.rates[ip]={'rx_bps':rx/dt/self._factor,'tx_bps':tx/dt/self._factor}
                    self._acc[ip]=[0,0]

"""Comprobaciones del gateway y conflictos IP antes de aplicar controles."""
from __future__ import annotations

import threading
import time


class GatewayGuard:
    def __init__(self):
        self.lock = threading.Lock()
        self.gateway_ip = ""
        self.baseline: str | None = None
        self.observed: str | None = None
        self.changed_at: float | None = None

    def observe(self, gateway_ip: str, mac: str) -> bool:
        with self.lock:
            if gateway_ip != self.gateway_ip:
                self.gateway_ip, self.baseline, self.observed = gateway_ip, mac, mac
                self.changed_at = None
                return False
            previous = self.observed
            self.observed = mac
            if self.baseline is None:
                self.baseline = mac
            self.changed_at = time.time() if mac != self.baseline else None
            return mac != self.baseline and mac != previous

    def accept(self):
        with self.lock:
            self.baseline = self.observed
            self.changed_at = None

    def snapshot(self) -> dict:
        with self.lock:
            return {"gateway_ip": self.gateway_ip, "baseline": self.baseline,
                    "observed": self.observed, "alert": self.changed_at is not None,
                    "changed_at": self.changed_at}

    def observe_neighbors(self, records):
        with self.lock:
            owners={}
            for record in records:
                if record.confirmed: owners.setdefault(record.ip,set()).add(record.mac)
            if not hasattr(self,'conflicts'): self.conflicts={}
            now=time.time()
            for ip,macs in owners.items():
                if len(macs)>1:
                    self.conflicts[ip]=now+90
            for ip,until in list(self.conflicts.items()):
                if until<=now:self.conflicts.pop(ip,None)

    def conflicted(self, ip):
        with self.lock:return getattr(self,'conflicts',{}).get(ip,0)>time.time()


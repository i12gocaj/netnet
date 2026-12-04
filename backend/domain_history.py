"""Cola acotada: BPF solo agrega metadatos; SQLite se escribe fuera de la captura."""
from __future__ import annotations
import re
import threading
import time
from backend import db
from backend.domains import hostname


class DomainHistory:
    def __init__(self, max_pending=8192):
        self.lock = threading.RLock()
        self.flush_lock = threading.RLock()
        self.pending = {}
        self.max_pending = max_pending
        self.error = None
        self.discarded = 0
        self._stop = threading.Event()
        self._worker = None

    def start(self):
        if self._worker and self._worker.is_alive(): return
        self._stop.clear()
        self._worker = threading.Thread(target=self._run, daemon=True, name='domain-history')
        self._worker.start()

    def _run(self):
        try:
            while not self._stop.wait(1): self.flush()
            self.flush()
        finally:
            connection = getattr(db._local, 'conn', None)
            if connection: connection.close(); del db._local.conn

    def stop(self):
        self._stop.set()
        if self._worker: self._worker.join(timeout=6)
        self.flush()

    def record(self, mac, names, source, protocol, timestamp=None):
        mac = mac.lower()
        if not re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', mac): return
        if source not in ('DNS', 'TLS SNI', 'HTTP Host'): return
        now = time.time() if timestamp is None else timestamp
        with self.lock:
            for raw in names:
                name = hostname(raw)
                if not name: continue
                key = (mac, name)
                if key not in self.pending:
                    if len(self.pending) >= self.max_pending:
                        self.discarded += 1
                        continue
                    self.pending[key] = dict(mac=mac, domain=name, first_seen=now,
                                             last_seen=now, sources=set(), protocols=set())
                row = self.pending[key]
                row['first_seen'] = min(row['first_seen'], now)
                row['last_seen'] = max(row['last_seen'], now)
                row['sources'].add(source); row['protocols'].add(protocol)

    def flush(self):
        with self.flush_lock:
            with self.lock:
                batch = self.pending
                self.pending = {}
            if not batch: return
            try:
                db.save_domains(list(batch.values()))
                self.error = None
            except Exception as exc:
                # Conserva lo no escrito para reintentar; una avería no mata BPF.
                with self.lock:
                    for key, old in batch.items():
                        current = self.pending.get(key)
                        if current:
                            current['first_seen'] = min(current['first_seen'], old['first_seen'])
                            current['last_seen'] = max(current['last_seen'], old['last_seen'])
                            current['sources'].update(old['sources']); current['protocols'].update(old['protocols'])
                        elif len(self.pending) < self.max_pending: self.pending[key] = old
                        else: self.discarded += 1
                    self.error = 'No se han podido guardar los dominios: ' + str(exc)

    def clear(self, device=''):
        with self.flush_lock:
            count = db.delete_domains(device)
            with self.lock:
                for key in list(self.pending):
                    if not device or key[0] == device.lower(): self.pending.pop(key)
                if not device: self.error = None; self.discarded = 0
            return count

    def status(self):
        with self.lock:
            return {'pending':len(self.pending), 'error':self.error, 'discarded':self.discarded,
                    'persistent':True, 'retention_seconds':None}

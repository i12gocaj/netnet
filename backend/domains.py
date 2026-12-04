"""Dominios observados: DNS correlacionado, HTTP Host y TLS ClientHello/SNI.

Solo conserva nombres y asociaciones temporales. Los buffers de cabeceras están
acotados y se descartan al identificar el protocolo; no guarda tráfico en disco.
"""
from __future__ import annotations
import ipaddress
import re
import struct
import threading
import time


def hostname(value: bytes | str) -> str | None:
    try:
        value = value.decode('ascii') if isinstance(value, bytes) else value
        value = value.strip().rstrip('.').lower()
        value = value.encode('idna').decode('ascii')
        if len(value) > 253 or '.' not in value or not re.fullmatch(r'[a-z0-9_-]+(?:\.[a-z0-9_-]+)+', value):
            return None
        try:
            ipaddress.ip_address(value)
            return None
        except ValueError:
            return value
    except (UnicodeError, AttributeError):
        return None


def tls_sni(data: bytes) -> tuple[bool, str | None]:
    """(completo, nombre). Solo handshake ClientHello, nunca descifra TLS."""
    if len(data) < 5:
        return False, None
    if data[0] != 22 or data[1] != 3:
        return True, None
    body = bytearray(); offset = 0
    while offset + 5 <= len(data):
        size = int.from_bytes(data[offset + 3:offset + 5], 'big')
        if size > 18432 or data[offset] != 22:
            return True, None
        if offset + 5 + size > len(data):
            return False, None
        body.extend(data[offset + 5:offset + 5 + size]); offset += 5 + size
        if len(body) >= 4 and len(body) >= 4 + int.from_bytes(body[1:4], 'big'):
            break
    if len(body) < 4 or len(body) < 4 + int.from_bytes(body[1:4], 'big'):
        return False, None
    if body[0] != 1:
        return True, None
    try:
        candidate = None
        encrypted = False
        p = 38  # handshake header + versión + random
        p += 1 + body[p]
        size = int.from_bytes(body[p:p+2], 'big'); p += 2 + size
        p += 1 + body[p]
        end = p + 2 + int.from_bytes(body[p:p+2], 'big'); p += 2
        if end > len(body): return True, None
        while p + 4 <= end:
            kind, size = struct.unpack_from('!HH', body, p); p += 4
            if p + size > end: return True, None
            if kind == 65037: encrypted = True  # IANA/RFC 9849: encrypted_client_hello
            if kind == 0 and size >= 5:
                q, stop = p + 2, p + size
                while q + 3 <= stop:
                    name_type = body[q]; n = int.from_bytes(body[q+1:q+3], 'big'); q += 3
                    if q + n > stop: return True, None
                    if name_type == 0: candidate = hostname(bytes(body[q:q+n]))
                    q += n
            p += size
        return True, None if encrypted else candidate
    except (IndexError, ValueError, struct.error):
        pass
    return True, None


class DomainHints:
    def __init__(self):
        self.lock = threading.RLock()
        self.pending = {}
        self.answers = {}   # (cliente, IP remota) -> nombre -> caducidad
        self.direct = {}    # tupla de conexión -> (nombre, fuente, caducidad)
        self.streams = {}   # máximo 256 cabeceras, 32 KiB por conexión
        self.last_prune = 0.0

    def clear(self):
        with self.lock:
            self.pending.clear(); self.answers.clear(); self.direct.clear(); self.streams.clear()

    def clear_buffers(self):
        with self.lock:
            self.pending.clear(); self.streams.clear()

    def prune_buffers(self):
        now=time.time()
        with self.lock:
            for key,value in list(self.streams.items()):
                if value['until']<=now:self.streams.pop(key,None)
            for key,value in list(self.pending.items()):
                if value[1]<=now:self.pending.pop(key,None)

    def forget(self, ip):
        with self.lock:
            for table in (self.pending, self.answers, self.direct, self.streams):
                for key in list(table):
                    if key[0] == ip: table.pop(key, None)

    def _prune(self, now):
        if now - self.last_prune < 10: return
        self.last_prune = now
        for key, value in list(self.pending.items()):
            if value[1] <= now: self.pending.pop(key, None)
        for key, value in list(self.direct.items()):
            if value[2] <= now: self.direct.pop(key, None)
        for key, value in list(self.streams.items()):
            if value['until'] <= now: self.streams.pop(key, None)
        for key, names in list(self.answers.items()):
            for name, until in list(names.items()):
                if until <= now: names.pop(name, None)
            if not names: self.answers.pop(key, None)

    def dns(self, src, dst, sport, dport, payload, protocol='UDP'):
        if len(payload) > 16384: return
        try:
            from scapy.layers.dns import DNS
            if protocol == 'TCP':
                if len(payload) < 2: return
                length = int.from_bytes(payload[:2], 'big')
                if length > len(payload)-2: return
                payload = payload[2:2+length]
            packet = DNS(payload)
            if not packet.qd or int(packet.opcode) != 0: return
            query = hostname(packet.qd[0].qname)
            if not query: return
            now = time.time()
            with self.lock:
                self._prune(now)
                if packet.qr == 0 and dport == 53:
                    key = (src, dst, sport, int(packet.id), protocol)
                    if len(self.pending) >= 2048: self.pending.pop(next(iter(self.pending)))
                    self.pending[key] = (query, now + 15)
                elif packet.qr == 1 and sport == 53:
                    key = (dst, src, dport, int(packet.id), protocol)
                    expected = self.pending.pop(key, None)
                    if not expected or expected[0] != query or expected[1] <= now: return
                    # Sigue solo CNAME conectados a la pregunta, nunca registros adicionales ajenos.
                    allowed = {query}
                    records = list(packet.an)[:64]
                    for _ in range(8):
                        previous = len(allowed)
                        for rr in records:
                            if int(rr.type) == 5 and hostname(rr.rrname) in allowed:
                                alias = hostname(rr.rdata)
                                if alias: allowed.add(alias)
                        if len(allowed) == previous: break
                    for rr in records:
                        if int(rr.type) not in (1, 28) or hostname(rr.rrname) not in allowed: continue
                        address = str(ipaddress.ip_address(rr.rdata))
                        if int(rr.ttl) <= 0: continue
                        if len(self.answers) >= 4096 and (dst,address) not in self.answers:
                            self.answers.pop(next(iter(self.answers)))
                        names = self.answers.setdefault((dst, address), {})
                        if len(names) < 8 or query in names:
                            names[query] = now + min(900, int(rr.ttl))
        except (ValueError, TypeError, IndexError, AttributeError, struct.error):
            return

    def tcp(self, key, seq, payload, reset=False):
        now = time.time()
        with self.lock:
            if reset:
                self.direct.pop(key, None); self.streams.pop(key, None)
            if not payload or key[3] not in (80, 8080, 443, 8443): return
            self._prune(now)
            if key in self.direct: return
            stream = self.streams.get(key)
            if stream is None:
                if not (payload[:1] == b'\x16' or payload.startswith((b'GET ', b'POST ', b'HEAD ', b'PUT ', b'OPTIONS '))): return
                if len(self.streams) >= 256: self.streams.pop(next(iter(self.streams)))
                stream = self.streams[key] = {'seq': seq, 'data': bytearray(), 'until': now+10, 'parts': {}}
            expected = (stream['seq'] + len(stream['data'])) & 0xffffffff
            if seq != expected:
                # Retransmisiones no duplican bytes; retiene hasta cuatro segmentos adelantados.
                if 0 < ((seq - expected) & 0xffffffff) < 32768 and len(stream['parts']) < 4:
                    if sum(map(len,stream['parts'].values())) + len(payload) <= 32768:
                        stream['parts'][seq] = bytes(payload)
                return
            stream['data'].extend(payload)
            while ((stream['seq']+len(stream['data'])) & 0xffffffff) in stream['parts']:
                stream['data'].extend(stream['parts'].pop((stream['seq']+len(stream['data'])) & 0xffffffff))
            data = bytes(stream['data'])
            if len(data) > 32768:
                self.streams.pop(key, None); return
            if data[:1] == b'\x16':
                complete, name = tls_sni(data); source = 'TLS SNI'
            else:
                complete = b'\r\n\r\n' in data or len(data) >= 16384
                match = re.search(br'\r\nHost:\s*([^\r\n]+)', data, re.I)
                name = hostname(match[1].split(b':',1)[0]) if match else None
                source = 'HTTP Host'
            if complete:
                self.streams.pop(key, None)
                if name:
                    if len(self.direct) >= 4096: self.direct.pop(next(iter(self.direct)))
                    self.direct[key] = (name, source, now+900)

    def lookup(self, client, remote, local_port, remote_port, protocol):
        now = time.time()
        with self.lock:
            direct = self.direct.get((client,remote,local_port,remote_port,protocol))
            if direct and direct[2] > now:
                return [direct[0]], direct[1], 'observado'
            names = sorted(n for n, until in self.answers.get((client,remote),{}).items() if until > now)
            return names, 'DNS' if names else None, 'candidato' if names else 'sin dominio visible'

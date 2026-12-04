"""Persistencia ligera con SQLite: alias, dispositivos conocidos y eventos.

Cada hilo usa su propia conexion: sqlite3 no permite compartir con seguridad una
conexion entre hilos, y aqui escriben varios (escaneo, reaper, endpoints). El
timeout de la conexion serializa las escrituras concurrentes sin un mutex global.
"""
from __future__ import annotations

import os
import json
import sqlite3
import threading
import time

_DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "netnet.db")
_local = threading.local()
_cache_lock = threading.Lock()
_event_version = 0
_recent_cache: dict[int, tuple[int, list[dict]]] = {}
_count_cache: dict[tuple[str, int], tuple[int, int]] = {}


def _conn() -> sqlite3.Connection:
    c = getattr(_local, "conn", None)
    if c is None:
        # timeout=5: si otro hilo esta escribiendo, espera hasta 5s en vez de
        # fallar con "database is locked".
        c = sqlite3.connect(_DB_PATH, timeout=5.0)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA busy_timeout=5000")
        _local.conn = c
    return c


def init() -> None:
    os.makedirs(os.path.dirname(_DB_PATH), exist_ok=True)
    c = _conn()
    try:
        os.chmod(_DB_PATH, 0o600)
    except OSError:
        pass
    c.executescript(
        """
        CREATE TABLE IF NOT EXISTS devices (
            mac        TEXT PRIMARY KEY,
            alias      TEXT,
            vendor     TEXT,
            first_seen REAL,
            last_seen  REAL,
            trusted    INTEGER DEFAULT 0,
            note       TEXT
        );
        CREATE TABLE IF NOT EXISTS events (
            id     INTEGER PRIMARY KEY AUTOINCREMENT,
            ts     REAL,
            type   TEXT,
            mac    TEXT,
            detail TEXT
        );
        CREATE TABLE IF NOT EXISTS domain_observations (
            mac TEXT NOT NULL,
            domain TEXT NOT NULL,
            first_seen REAL NOT NULL,
            last_seen REAL NOT NULL,
            dns_seen INTEGER NOT NULL DEFAULT 0,
            tls_seen INTEGER NOT NULL DEFAULT 0,
            http_seen INTEGER NOT NULL DEFAULT 0,
            tcp_seen INTEGER NOT NULL DEFAULT 0,
            udp_seen INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (mac, domain)
        );
        CREATE INDEX IF NOT EXISTS domain_last_seen
            ON domain_observations(last_seen DESC, mac, domain);
        """
    )
    c.execute("PRAGMA journal_mode=WAL")
    columns = {row[1] for row in c.execute("PRAGMA table_info(devices)")}
    for name, kind in {
        "ip": "TEXT", "hostname": "TEXT", "model": "TEXT",
        "identity_json": "TEXT", "last_confirmed": "REAL DEFAULT 0",
    }.items():
        if name not in columns:
            c.execute(f"ALTER TABLE devices ADD COLUMN {name} {kind}")
    c.execute(
        "DELETE FROM events WHERE id NOT IN "
        "(SELECT id FROM events ORDER BY id DESC LIMIT 5000)"
    )
    c.commit()
    # El inventario contiene MAC, alias y actividad de una red domestica.
    # No debe ser legible por otros usuarios del mismo Mac.
    for path in (_DB_PATH, _DB_PATH+'-wal', _DB_PATH+'-shm'):
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def upsert_device(mac: str, vendor: str | None, ts: float) -> bool:
    """Inserta o actualiza el dispositivo. Devuelve True si es nuevo (nunca visto)."""
    return mac in upsert_devices([(mac, vendor, ts)])


def upsert_devices(rows: list[tuple[str, str | None, float]]) -> set[str]:
    """Actualiza un escaneo completo en una sola transaccion.

    Devuelve las MAC que no existian antes. Evita un commit por dispositivo y
    reduce mucho el tiempo durante el que el escaneo compite con el WebSocket.
    """
    if not rows:
        return set()
    c = _conn()
    macs = [row[0] for row in rows]
    existing: set[str] = set()
    for start in range(0, len(macs), 500):
        chunk = macs[start:start + 500]
        marks = ",".join("?" for _ in chunk)
        existing.update(
            r[0]
            for r in c.execute(
                f"SELECT mac FROM devices WHERE mac IN ({marks})", chunk
            ).fetchall()
        )
    c.executemany(
        "INSERT INTO devices (mac, vendor, first_seen, last_seen) VALUES (?,?,?,?) "
        "ON CONFLICT(mac) DO UPDATE SET "
        "last_seen=excluded.last_seen, vendor=CASE WHEN excluded.vendor='Desconocido' "
        "THEN COALESCE(devices.vendor, excluded.vendor) ELSE excluded.vendor END",
        [(mac, vendor, ts, ts) for mac, vendor, ts in rows],
    )
    c.commit()
    return set(macs) - existing


def set_alias(mac: str, alias: str) -> None:
    now = time.time()
    c = _conn()
    c.execute(
        "INSERT INTO devices (mac, alias, first_seen, last_seen) VALUES (?,?,?,?) "
        "ON CONFLICT(mac) DO UPDATE SET alias=excluded.alias",
        (mac, alias, now, now),
    )
    c.commit()


def set_trusted(mac: str, trusted: bool) -> None:
    c = _conn()
    c.execute("UPDATE devices SET trusted=? WHERE mac=?", (1 if trusted else 0, mac))
    c.commit()


def get_meta() -> dict[str, dict]:
    """Mapa mac -> fila de metadatos persistidos."""
    rows = _conn().execute("SELECT * FROM devices").fetchall()
    return {r["mac"]: dict(r) for r in rows}


def save_details(rows: list[dict]) -> None:
    """Guarda identidad por MAC y presencia confirmada en una sola transacción."""
    if not rows:
        return
    c = _conn()
    c.executemany(
        "UPDATE devices SET ip=?, hostname=?, model=?, identity_json=?, "
        "last_confirmed=? WHERE mac=?",
        [(r["ip"], r["hostname"], r["model"], json.dumps({
            "name_source": r["name_source"], "model_source": r["model_source"],
            "services": r["services"], "discovery_sources": r["discovery_sources"],
        }), r["last_seen"], r["mac"]) for r in rows],
    )
    c.commit()


def record_event(type_: str, mac: str, detail: str = "") -> None:
    global _event_version
    c = _conn()
    c.execute(
        "INSERT INTO events (ts, type, mac, detail) VALUES (?,?,?,?)",
        (time.time(), type_, mac, detail),
    )
    c.commit()
    with _cache_lock:
        _event_version += 1
        _recent_cache.clear()
        _count_cache.clear()


def recent_events(limit: int = 60) -> list[dict]:
    limit = max(1, min(int(limit), 500))
    with _cache_lock:
        cached = _recent_cache.get(limit)
        version = _event_version
        if cached and cached[0] == version:
            return [dict(row) for row in cached[1]]
    rows = _conn().execute(
        "SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    result = [dict(r) for r in rows]
    with _cache_lock:
        _recent_cache[limit] = (version, result)
    return [dict(row) for row in result]


def count_events_since(type_: str, since: float) -> int:
    bucket = int(since // 30)
    key = (type_, bucket)
    with _cache_lock:
        cached = _count_cache.get(key)
        version = _event_version
        if cached and cached[0] == version:
            return cached[1]
    count = int(
        _conn().execute(
            "SELECT COUNT(*) FROM events WHERE type=? AND ts>=?", (type_, since)
        ).fetchone()[0]
    )
    with _cache_lock:
        _count_cache.clear()
        _count_cache[key] = (version, count)
    return count


def save_domains(rows: list[dict]) -> None:
    """Un dominio por MAC; combina fuentes sin contar paquetes como visitas."""
    if not rows:
        return
    c = _conn()
    with c:
        c.executemany(
            "INSERT INTO domain_observations VALUES (?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(mac,domain) DO UPDATE SET "
            "first_seen=MIN(first_seen,excluded.first_seen), "
            "last_seen=MAX(last_seen,excluded.last_seen), "
            "dns_seen=MAX(dns_seen,excluded.dns_seen), "
            "tls_seen=MAX(tls_seen,excluded.tls_seen), "
            "http_seen=MAX(http_seen,excluded.http_seen), "
            "tcp_seen=MAX(tcp_seen,excluded.tcp_seen), "
            "udp_seen=MAX(udp_seen,excluded.udp_seen)",
            [(r['mac'], r['domain'], r['first_seen'], r['last_seen'],
              int('DNS' in r['sources']), int('TLS SNI' in r['sources']),
              int('HTTP Host' in r['sources']), int('TCP' in r['protocols']),
              int('UDP' in r['protocols'])) for r in rows],
        )


def list_domains(domain='', device='', protocol='', evidence='', limit=200, offset=0) -> dict:
    clauses, args = [], []
    if domain:
        value = domain.strip().lower().rstrip('.')
        value = value.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')
        clauses.append("d.domain LIKE ? ESCAPE '\\'"); args.append('%' + value + '%')
    if device:
        clauses.append('d.mac=?'); args.append(device.lower())
    if protocol.upper() in ('TCP', 'UDP'):
        clauses.append('d.' + protocol.lower() + '_seen=1')
    if evidence == 'observed':
        clauses.append('(d.tls_seen=1 OR d.http_seen=1)')
    elif evidence == 'candidate':
        clauses.append('(d.tls_seen=0 AND d.http_seen=0)')
    where = ' WHERE ' + ' AND '.join(clauses) if clauses else ''
    c = _conn()
    # Un mismo snapshot para total y página, aunque otro hilo esté guardando.
    c.execute('SAVEPOINT domain_page')
    try:
        total = c.execute('SELECT COUNT(*) FROM domain_observations d' + where, args).fetchone()[0]
        rows = c.execute(
            'SELECT d.*, COALESCE(NULLIF(v.alias,\'\'), NULLIF(v.hostname,\'\'), d.mac) AS device_name '
            'FROM domain_observations d LEFT JOIN devices v ON v.mac=d.mac' + where +
            ' ORDER BY d.last_seen DESC, d.mac, d.domain LIMIT ? OFFSET ?',
            [*args, limit, offset],
        ).fetchall()
    finally:
        c.execute('RELEASE domain_page')
    results = []
    for row in rows:
        r = dict(row)
        sources = [label for flag, label in (('dns_seen','DNS'),('tls_seen','TLS SNI'),('http_seen','HTTP Host')) if r[flag]]
        protocols = [p for p in ('TCP','UDP') if r[p.lower() + '_seen']]
        results.append({k:r[k] for k in ('mac','domain','device_name','first_seen','last_seen')} | {
            'sources':sources, 'protocols':protocols,
            'confidence':'observado' if r['tls_seen'] or r['http_seen'] else 'candidato DNS',
        })
    return {'domains':results, 'total':total, 'limit':limit, 'offset':offset, 'persistent':True}


def delete_domains(device='') -> int:
    c = _conn()
    with c:
        result = c.execute('DELETE FROM domain_observations WHERE mac=?', (device.lower(),)) if device else c.execute('DELETE FROM domain_observations')
    return result.rowcount

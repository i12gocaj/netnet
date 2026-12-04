"""Lectura de vecinos IPv4 mediante la ABI pública de rutas de Darwin.

No depende de la salida de arp(8). rt_msghdr v5, rt_metrics y sockaddr_dl
siguen los headers net/route.h y net/if_dl.h del SDK de macOS.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import socket
import struct
import sys

HEADER_SIZE = 92  # rt_msghdr: 36 bytes + 14 métricas de 32 bits
MAX_DUMP = 16 * 1024 * 1024


def parse_routes(data: bytes) -> list[tuple[str, str, int]]:
    out = []
    offset = 0
    while offset + HEADER_SIZE <= len(data):
        length, version, _, index = struct.unpack_from("=HBBH", data, offset)
        if length < HEADER_SIZE or offset + length > len(data):
            break
        flags, addrs = struct.unpack_from("=II", data, offset + 8)
        if version == 5 and flags & 0x400:  # RTF_LLINFO
            addresses = {}
            cursor, end = offset + HEADER_SIZE, offset + length
            for bit in range(8):
                if not addrs & (1 << bit):
                    continue
                if cursor + 2 > end:
                    break
                size = data[cursor]
                if size < 2 or cursor + size > end:
                    break
                addresses[bit] = data[cursor:cursor + size]
                cursor += (size + 3) & ~3  # Darwin alinea sockaddr a 32 bits
            dst, link = addresses.get(0, b""), addresses.get(1, b"")
            if len(dst) >= 8 and dst[1] in (2, 30) and len(link) >= 8 and link[1] == 18:
                name_length, mac_length = link[5], link[6]
                start = 8 + name_length
                if mac_length == 6 and start + 6 <= len(link):
                    if dst[1] == 30:
                        if len(dst) < 28:
                            offset += length
                            continue
                        raw = bytearray(dst[8:24])
                        if raw[0] == 0xfe and raw[1] & 0xc0 == 0x80:
                            raw[2:4] = b'\0\0'  # índice de scope embebido en rutas Darwin
                        ip = socket.inet_ntop(socket.AF_INET6, bytes(raw))
                    else:
                        ip = socket.inet_ntoa(dst[4:8])
                    mac = ":".join(f"{b:02x}" for b in link[start:start + 6])
                    out.append((ip, mac, index))
        offset += length
    return out


def read_neighbors(family: int = socket.AF_INET) -> list[tuple[str, str, str]] | None:
    if sys.platform != "darwin":
        return None
    try:
        libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
        sysctl = libc.sysctl
        sysctl.argtypes = [ctypes.POINTER(ctypes.c_int), ctypes.c_uint,
                          ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t),
                          ctypes.c_void_p, ctypes.c_size_t]
        sysctl.restype = ctypes.c_int
        # CTL_NET, PF_ROUTE, protocolo, AF_INET, NET_RT_FLAGS, RTF_LLINFO
        mib = (ctypes.c_int * 6)(4, 17, 0, int(family), 2, 0x400)
        for _ in range(3):  # la tabla puede crecer entre consultar tamaño y leer
            size = ctypes.c_size_t()
            if sysctl(mib, 6, None, ctypes.byref(size), None, 0) != 0 or size.value > MAX_DUMP:
                return None
            if not size.value:
                return []
            buffer = ctypes.create_string_buffer(size.value)
            if sysctl(mib, 6, buffer, ctypes.byref(size), None, 0) == 0:
                out = []
                for ip, mac, index in parse_routes(buffer.raw[:size.value]):
                    try:
                        out.append((ip, mac, socket.if_indextoname(index)))
                    except OSError:
                        continue
                return out
        return None
    except (OSError, AttributeError, TypeError):
        return None

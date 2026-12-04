"""Paquete Wake-on-LAN y emisión UDP, sin prometer que el receptor despierte."""
import socket

from backend.scanner import valid_mac


def magic_packet(mac: str) -> bytes:
    if not valid_mac(mac):
        raise ValueError("MAC individual no válida")
    return bytes.fromhex("ff" * 6 + mac.replace(":", "") * 16)


def send(mac: str, source_ip: str, destination: str, port: int = 9) -> None:
    packet = magic_packet(mac)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.bind((source_ip, 0))
        sock.sendto(packet, (destination, port))

"""Panel con datos sintéticos y SQLite temporal para revisión de UX.

Ejecutar desde la raíz: PYTHONPATH=. .venv/bin/python tests/preview_server.py.
No inicia monitor, descubrimiento ni control de red.
"""
import os
import tempfile
import time

import uvicorn

from backend import db, main
from backend.netinfo import NetEnv
from backend.scanner import Seen
from backend.control import Controller
from backend.meter import Meter


class PreviewController(Controller):
    """Transiciones y caducidad reales; todas las operaciones de SO son dobles."""
    def ensure_gw_mac(self): return "00:11:22:33:44:01"
    def _enable_forwarding(self): return True
    def _disable_forwarding(self): pass
    def _configure_pipe(self, *args): return True
    def _apply_pf(self): return True
    def _teardown_pf(self): pass
    def _delete_pipes(self, *args): pass
    def _send_poison(self, *args): return True
    def _send_heal(self, *args): pass


class PreviewMeter(Meter):
    def _start_sniffer(self): return True
    def add(self, ip, owner='control'):
        result=super().add(ip,owner)
        if ':' not in ip:
            from scapy.layers.l2 import Ether
            from scapy.layers.inet import IP,TCP
            mac=self._identities.get(ip,'00:11:22:33:44:20')
            domain='video.example' if ip.endswith('.20') else 'updates.example'
            self._on_pkt(Ether(src=mac,dst=self.local_mac)/IP(src=ip,dst='198.51.100.42')/TCP(sport=51000,dport=80,seq=1)/('GET / HTTP/1.1\r\nHost: '+domain+'\r\n\r\n').encode())
        return result


def run():
    with tempfile.TemporaryDirectory(prefix="netnet-preview-") as temp:
        db._DB_PATH = os.path.join(temp, "preview.db")
        db.init()
        state = main.STATE
        state.set_env(NetEnv("en0", "192.168.1.10", "00:11:22:33:44:10",
                             "0xffffff00", "192.168.1.0/24", "192.168.1.1"))
        state.update_from_scan([
            Seen("192.168.1.1", "00:11:22:33:44:01"),
            Seen("192.168.1.10", "00:11:22:33:44:10", "MacBook de pruebas"),
            Seen("192.168.1.20", "02:11:22:33:44:20"),
            Seen("192.168.1.30", "00:11:22:33:44:30"),
            Seen("192.168.1.40", "00:11:22:33:44:40", "PC escritorio"),
            Seen("192.168.1.50", "02:11:22:33:44:50", confirmed=False),
        ])
        now = time.time()
        extra = max(0,min(200,int(os.environ.get('NETNET_PREVIEW_DEVICES','0'))))
        addresses=[i for i in range(2,255) if i not in (10,20,21,30,40,50)]
        state.update_from_scan([Seen(f'192.168.1.{ip}',f'02:aa:bb:00:{i//256:02x}:{i%256:02x}')
                                for i,ip in enumerate(addresses[:extra])])
        unnamed = os.environ.get('NETNET_PREVIEW_UNNAMED') == '1'
        if unnamed:
            state.update_from_scan([Seen('192.168.1.21','6e:63:b9:22:2d:5c')])
            state.get('02:11:22:33:44:50').alias='Cafe'
            db.save_domains([{'mac':mac,'domain':domain,'first_seen':now-30,'last_seen':now,
                              'sources':{'TLS SNI'},'protocols':{'TCP'}} for mac,domain in (
                ('6e:63:b9:22:2d:5c','dispositivo.example'),
                ('02:11:22:33:44:99','historico.example'))])
        # Reproduce listas largas sin capturar tráfico ni usar la base real.
        count = max(0,min(500,int(os.environ.get('NETNET_PREVIEW_DOMAINS','0'))))
        db.save_domains([{'mac':state.env.mac,'domain':f'servicio-{i:02d}.example',
                         'first_seen':now-3600,'last_seen':now-i,'sources':{'TLS SNI'},
                         'protocols':{'TCP'}} for i in range(count)])
        state.apply_identity({
            "192.168.1.20": {"signals": [{"source": "mDNS", "name": "iPhone de pruebas",
                "model": "iPhone", "services": ["_airplay._tcp"], "observed_at": now, "expires_at": now + 120}]},
            "192.168.1.30": {"signals": [{"source": "mDNS", "name": "Impresora del salón",
                "model": "LaserJet", "services": ["_ipp._tcp"], "observed_at": now, "expires_at": now + 120}]},
            "192.168.1.60": {"signals": [{"source": "SSDP", "name": "Pantalla con identidad parcial",
                "model": "Smart TV", "observed_at": now, "expires_at": now + 3600}]},
        })
        state.get("00:11:22:33:44:40").online = False
        state.get("00:11:22:33:44:40").last_seen = now - 3600
        state.get("02:11:22:33:44:20").ipv6=['fd00::20']
        state.health = {"net_samples": 8, "gw_samples": 12, "rtt_gw": 3.2, "rtt_net": 18.6,
                        "loss": 0, "jitter": 2.1, "saturation": 8, "rx_bps": 20000, "tx_bps": 1000}
        # Las únicas acciones revisadas usan SQLite temporal. Puertos y scan son dobles.
        main._scan_ports = lambda *a, **k: [{"port": 631, "service": "IPP"}]
        main.scanner.scan = lambda *a, **k: []
        main.recon.inspect=lambda ip,ports,scope='': {'ip':ip,'observed_at':time.time(),
            'signals':[{'source':'HTTP','port':80,'server':'Home Assistant','title':'Casa de pruebas'}],
            'product_hints':['Home Assistant'],'detail':'Datos sintéticos para revisión de interfaz'}
        if os.environ.get("NETNET_PREVIEW_CONTROL") == "1":
            original_snapshot = state.snapshot
            def preview_snapshot():
                data=dict(original_snapshot(),root=True)
                if unnamed:
                    # Simula un servidor anterior que aún envía la IP como nombre.
                    for device in data['devices']:
                        if device['mac']=='6e:63:b9:22:2d:5c':device['name']=device['ip']
                return data
            state.snapshot = preview_snapshot
            main._require_root = lambda: None
            main.CTL = PreviewController(state.env)
            # Solo el listener HTTP de la fixture usa loopback; nunca interfaces reales.
            from backend.http_tricks import HTTPTricks
            main.HTTP_TRICKS = HTTPTricks(main.CTL)
            main.HTTP_TRICKS.bind = '127.0.0.1'
            main.METER = PreviewMeter("en0", state.env.mac, history=main.HISTORY)
            threading = __import__("threading")
            threading.Thread(target=main._reaper_loop, daemon=True).start()
        uvicorn.run(main.app, host="127.0.0.1", port=8878, lifespan="off", log_level="warning")


if __name__ == "__main__":
    run()

"""Captura propia y SQLite temporal; no cambia ARP, PF, DNS ni forwarding."""
import json
import os
import socket
import ssl
import sys
import tempfile
import threading
import time
from pathlib import Path
from backend import db,netinfo
from backend.domain_history import DomainHistory
from backend.meter import Meter


def run():
    report={'passed':False,'scope':'HTTPS propio del Mac, sin controles sobre otros equipos','checks':[]}
    def check(name,condition):
        report['checks'].append({'name':name,'passed':bool(condition)})
        if not condition:raise RuntimeError(name)
    usage=None
    try:
        env=netinfo.detect()
        check('interfaz nativa disponible',bool(env and env.ip and env.mac))
        with tempfile.TemporaryDirectory(prefix='netnet-domain-live-') as tmp:
            db._DB_PATH=os.path.join(tmp,'history.db');db._local=threading.local();db.init()
            history=DomainHistory();usage=Meter(env.iface,env.mac,history=history)
            usage.set_identity(env.ip,env.mac)
            check('captura real preparada',usage.add(env.ip))
            context=ssl.create_default_context()
            with socket.create_connection(('104.20.23.154',443),timeout=6) as raw:
                with context.wrap_socket(raw,server_hostname='example.com') as tls:
                    tls.sendall(b'HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n')
                    response=tls.recv(4096)
            check('HTTPS con certificado verificado respondió',response.startswith(b'HTTP/1.1 200'))
            deadline=time.monotonic()+3
            while time.monotonic()<deadline:
                history.flush()
                if db.list_domains(domain='example.com')['total']:break
                time.sleep(.05)
            usage.clear();usage=None
            row=db.list_domains(domain='example.com')['domains']
            check('SNI atribuido a la MAC propia',len(row)==1 and row[0]['mac']==env.mac and 'TLS SNI' in row[0]['sources'])
            db._local.conn.close();del db._local.conn
            db.init()
            saved=db.list_domains(device=env.mac,domain='example.com')['domains']
            check('registro sobrevive a cerrar y reabrir SQLite',len(saved)==1)
            history.record(env.mac,['example.com'],'TLS SNI','TCP');history.flush()
            check('dominio deduplicado al observarse de nuevo',db.list_domains(device=env.mac,domain='example.com')['total']==1)
            report['observation']=saved[0]
            db._local.conn.close()
        report['passed']=True
    except Exception as exc:
        report['error']=str(exc)
        if usage:usage.clear()
    output=Path('output/domains-http/physical-history.json');output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(report,ensure_ascii=False,indent=2));output.chmod(0o600)
    print(json.dumps(report,ensure_ascii=False))
    return 0 if report['passed'] else 1


if __name__=='__main__':sys.exit(run())

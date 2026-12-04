"""Identificación activa acotada mediante servicios que el propio equipo expone."""
from __future__ import annotations
import concurrent.futures
import hashlib
import html
import ipaddress
import re
import socket
import ssl
import subprocess
import time



def http_probe(host: str, port: int) -> dict:
    address=ipaddress.ip_address(host.split("%",1)[0])
    url_host=f'[{host}]' if address.version==6 else host
    deadline=time.monotonic()+3
    with socket.create_connection((host,port),timeout=1) as stream:
        stream.sendall((f'GET / HTTP/1.1\r\nHost: {url_host}\r\nConnection: close\r\nUser-Agent: netnet-detective/1.0\r\n\r\n').encode('ascii'))
        data=bytearray()
        while len(data)<32768 and time.monotonic()<deadline:
            stream.settimeout(max(.01,min(.6,deadline-time.monotonic())))
            try: chunk=stream.recv(min(4096,32768-len(data)))
            except socket.timeout: continue
            if not chunk: break
            data.extend(chunk)
    text=bytes(data).decode('utf-8','replace')
    header,_,body=text.partition('\r\n\r\n')
    status=re.match(r'HTTP/\d(?:\.\d)? (\d{3})',header)
    server=re.search(r'(?im)^Server:\s*([^\r\n]+)',header)
    title=re.search(r'<title[^>]*>(.*?)</title>',body,re.I|re.S)
    return {'source':'HTTP','port':port,'server':server[1][:200] if server else '',
            'title':html.unescape(re.sub(r'\s+',' ',title[1])).strip()[:200] if title else '',
            'status':int(status[1]) if status else None}


def tls_probe(host: str, port: int) -> dict:
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname=False;context.verify_mode=ssl.CERT_NONE
    with socket.create_connection((host,port),timeout=1.5) as tcp:
        with context.wrap_socket(tcp,server_hostname=None) as tls:
            der=tls.getpeercert(binary_form=True)
    pem=ssl.DER_cert_to_PEM_cert(der)
    decoded=subprocess.run(['/usr/bin/openssl','x509','-noout','-subject','-issuer','-enddate'],
        input=pem,text=True,capture_output=True,timeout=1).stdout.strip()
    return {'source':'TLS','port':port,'certificate_sha256':hashlib.sha256(der).hexdigest(),
            'certificate':decoded[:1500],'verified':False}

def inspect(ip: str, ports: list[dict], scope: str='') -> dict:
    address=ipaddress.ip_address(ip.split('%',1)[0])
    host=ip+(('%'+scope) if address.version==6 and address.is_link_local and '%' not in ip else '')
    family=socket.AF_INET6 if address.version==6 else socket.AF_INET
    selected=[p['port'] for p in ports if p['port'] in (22,80,443,8080,8443)][:5]
    def probe(port):
        try:
            if port==22:
                with socket.socket(family,socket.SOCK_STREAM) as sock:
                    sock.settimeout(1.2);sock.connect((host,port))
                    banner=sock.recv(512).decode('utf-8','replace').strip().splitlines()[0]
                return {'source':'SSH','port':port,'banner':banner[:250]}
            if port in (443,8443):
                return tls_probe(host,port)
            return http_probe(host,port)

        except Exception as exc:
            return {'source':'probe','port':port,'error':str(exc)[:180]}
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
        signals=list(pool.map(probe,selected))
    # Solo sugiere un producto si aparece literalmente en una evidencia.
    text=' '.join(str(value) for row in signals for value in row.values()).lower()
    products=[name for name in ('Synology','QNAP','OpenWrt','FRITZ!Box','Home Assistant','ESPHome','Tasmota','Brother','Epson','HP LaserJet','Raspberry Pi') if name.lower() in text]
    return {'ip':ip,'observed_at':time.time(),'signals':signals,'product_hints':products,
            'detail':'Declaraciones de servicios, no identidad autenticada; certificados mostrados sin validar su confianza'}

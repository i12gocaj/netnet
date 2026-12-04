"""Bromas HTTP/80 temporales. No acepta CONNECT ni intercepta TLS."""
from __future__ import annotations
import base64
import html
import http.client
import ipaddress
import re
import socket
import threading
import time
import urllib.parse
import uuid
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY = 2 * 1024 * 1024
HOP = {'connection','keep-alive','proxy-authenticate','proxy-authorization',
       'te','trailer','transfer-encoding','upgrade','content-length'}


def destination(value):
    if not isinstance(value,str) or len(value)>4096 or '\\' in value or any(ord(c)<32 or ord(c)==127 for c in value):
        raise ValueError('Introduce una URL HTTP o HTTPS válida')
    try:
        parsed=urllib.parse.urlsplit(value)
        if parsed.scheme not in ('http','https') or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError()
        host=parsed.hostname.encode('idna').decode('ascii')
        host='['+host+']' if ':' in host else host
        authority=host+(':'+str(parsed.port) if parsed.port else '')
        parsed=parsed._replace(netloc=authority,
            path=urllib.parse.quote(parsed.path,safe="/:@-._~!$&'()*+,;=%"),
            query=urllib.parse.quote(parsed.query,safe="/:?@-._~!$&'()*+,;=%"),
            fragment=urllib.parse.quote(parsed.fragment,safe="/:?@-._~!$&'()*+,;=%"))
    except (ValueError,UnicodeError):
        raise ValueError('Introduce una URL HTTP o HTTPS sin usuario ni contraseña') from None
    return urllib.parse.urlunsplit(parsed)


def image_setting(value):
    if isinstance(value,str) and value.startswith('data:'):
        match=re.fullmatch(r'data:(image/(?:png|jpeg|gif|webp|avif));base64,([A-Za-z0-9+/=]+)',value)
        if not match or len(value)>MAX_BODY*1.4:raise ValueError('Elige PNG, JPEG, GIF, WebP o AVIF de hasta 2 MiB')
        try: data=base64.b64decode(match[2],validate=True)
        except ValueError:raise ValueError('Imagen inválida') from None
        if len(data)>MAX_BODY:raise ValueError('La imagen supera 2 MiB')
        return match[1],data
    return None,destination(value)


class ImageHTML(HTMLParser):
    def __init__(self,url):
        super().__init__(convert_charrefs=False);self.url=url;self.parts=[];self.picture=0;self.size=0
    def _append(self,value):
        self.size+=len(value)
        if self.size>MAX_BODY:raise ValueError('HTML modificado demasiado grande')
        self.parts.append(value)
    def _tag(self,tag,attrs,closed=False):
        if tag=='picture':self.picture+=1
        if tag=='img' or (tag=='source' and self.picture):
            attrs=[(k,v) for k,v in attrs if k not in ('src','srcset','data-src','data-srcset','loading','integrity')]
            attrs.append(('src' if tag=='img' else 'srcset',self.url))
        self._append('<'+tag+''.join(' '+k+('="'+html.escape(v,quote=True)+'"' if v is not None else '') for k,v in attrs)+(' />' if closed else '>'))
    def handle_starttag(self,tag,attrs):self._tag(tag,attrs)
    def handle_startendtag(self,tag,attrs):self._tag(tag,attrs,True)
    def handle_endtag(self,tag):
        if tag=='picture':self.picture=max(0,self.picture-1)
        self._append('</'+tag+'>')
    def handle_data(self,data):self._append(data)
    def handle_entityref(self,name):self._append('&'+name+';')
    def handle_charref(self,name):self._append('&#'+name+';')
    def handle_comment(self,data):self._append('<!--'+data+'-->')
    def handle_decl(self,decl):self._append('<!'+decl+'>')
    def handle_pi(self,data):self._append('<?'+data+'>')


class _Server(ThreadingHTTPServer):
    daemon_threads=True
    def __init__(self,*args,**kwargs):
        self.slots=threading.BoundedSemaphore(16)
        super().__init__(*args,**kwargs)
    def verify_request(self,request,address):
        return self.manager.for_peer(address[0]) is not None
    def process_request(self,request,address):
        if not self.slots.acquire(False):request.close();return
        try:super().process_request(request,address)
        except Exception:self.slots.release();raise
    def process_request_thread(self,request,address):
        try:super().process_request_thread(request,address)
        finally:self.slots.release()


class _Handler(BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    def log_message(self,*args):pass  # No registra URL, cabeceras ni contenido.
    def setup(self):
        super().setup();self.connection.settimeout(3);self.upstream=None;self.origin_socket=None
        self.timer=threading.Timer(12,self.abort);self.timer.daemon=True;self.timer.start()
    def abort(self):
        for sock in (self.connection,self.origin_socket):
            if sock:
                try:sock.shutdown(socket.SHUT_RDWR)
                except OSError:pass
                try:sock.close()
                except OSError:pass
    def finish(self):
        self.timer.cancel()
        if self.upstream:self.upstream.close()
        try:super().finish()
        except OSError:pass
    def reply(self,status,body=b'',headers=()):
        token=getattr(self,'job_token',None)
        if token:
            current=self.server.manager.for_peer(self.client_address[0])
            if not current or current['token']!=token:self.close_connection=True;return
        self.send_response(status)
        for key,value in headers:self.send_header(key,value)
        self.send_header('Content-Length',str(len(body)))
        self.send_header('Cache-Control','no-store')
        self.send_header('Connection','close');self.end_headers();self.close_connection=True
        if self.command!='HEAD':self.wfile.write(body)
    def do_GET(self):self.handle_http()
    def do_HEAD(self):self.handle_http()
    def do_POST(self):self.handle_http()
    def do_CONNECT(self):self.reply(405,b'HTTPS no se intercepta')
    def handle_http(self):
        manager=self.server.manager
        job=manager.for_peer(self.client_address[0])
        if not job:self.reply(403,b'No hay una prueba HTTP autorizada para este equipo');return
        self.job_token=job['token']
        try:
            if len(self.headers.as_bytes())>32768: self.reply(431);return
            if job['mode']=='redirect':
                self.reply(303 if self.command=='POST' else 302,headers=[('Location',job['url'])]);return
            if self.path=='/__netnet_image' and job['image_type']:
                self.reply(200,job['image'],[('Content-Type',job['image_type'])]);return
            url=job['url'] if not job['image_type'] else f'http://{manager.bind}:{manager.port}/__netnet_image'
            target=urllib.parse.urlsplit(self.path)
            if target.scheme and (target.scheme!='http' or target.netloc!=self.headers.get('Host')):
                self.reply(400);return
            host_values=self.headers.get_all('Host',[])
            if len(host_values)!=1 or any(c in host_values[0] for c in ('/','@','\\')):self.reply(400);return
            host=urllib.parse.urlsplit('http://'+host_values[0])
            if not host.hostname or host.port not in (None,80):self.reply(400);return
            if self.headers.get('Transfer-Encoding'):self.reply(400);return
            lengths=self.headers.get_all('Content-Length',[])
            if len(lengths)>1:self.reply(400);return
            size=int(lengths[0]) if lengths else 0
            if not 0<=size<=MAX_BODY:self.reply(413);return
            body=self.rfile.read(size) if size else None
            if size and len(body)!=size:self.reply(400);return
            address,port=manager.origin_endpoint(host.hostname)
            self.upstream=http.client.HTTPConnection(address,port,timeout=3)
            self.upstream.connect();self.origin_socket=self.upstream.sock
            headers={k:v for k,v in self.headers.items() if k.lower() not in HOP|{'accept-encoding','if-none-match','if-modified-since'}}
            headers.update({'Host':host_values[0],'Accept-Encoding':'identity','Connection':'close'})
            path=urllib.parse.urlunsplit(('', '', target.path or '/',target.query,''))
            self.upstream.request(self.command,path,body=body,headers=headers)
            response=self.upstream.getresponse()
            content=response.read(MAX_BODY+1)
            if len(content)>MAX_BODY:self.reply(502,b'Respuesta HTTP demasiado grande para esta prueba');return
            kind=response.getheader('Content-Type','')
            if kind.lower().startswith('image/'):
                if job['image_type']:self.reply(200,job['image'],[('Content-Type',job['image_type'])])
                else:self.reply(302,headers=[('Location',url)])
                return
            rewritten=False
            if 'text/html' in kind.lower() and not response.getheader('Content-Encoding') and self.command!='HEAD':
                match=re.search(r'charset=["\']?([\w-]+)',kind,re.I)
                charset=match[1] if match else 'utf-8'
                parser=ImageHTML(url);parser.feed(content.decode(charset,errors='replace'));parser.close()
                content=''.join(parser.parts).encode('utf-8');kind='text/html; charset=utf-8';rewritten=True
                if len(content)>MAX_BODY:self.reply(502,b'HTML modificado demasiado grande');return
            exclude=HOP|{'cache-control','content-type'}
            if rewritten:exclude|={'etag','content-md5','digest','content-encoding'}
            output=[(k,v) for k,v in response.getheaders() if k.lower() not in exclude]
            if kind:output.append(('Content-Type',kind))
            self.reply(response.status,content,output)
        except (OSError,ValueError,LookupError,http.client.HTTPException):
            try:self.reply(502,b'No se pudo completar la peticion HTTP de prueba')
            except OSError:pass


class HTTPTricks:
    def __init__(self,controller):
        self.controller=controller;self.bind=controller.env.ip
        self.lock=threading.RLock();self.jobs={};self.server=None;self.thread=None;self.port=None
    def origin_endpoint(self,host):
        addresses=socket.getaddrinfo(host,80,type=socket.SOCK_STREAM,family=socket.AF_INET)
        for entry in addresses:
            ip=ipaddress.ip_address(entry[4][0])
            if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or str(ip)==self.bind:continue
            return str(ip),80
        raise ValueError('Destino HTTP no permitido')
    def start(self,dev,mode,url,seconds=30,image=None):
        if mode not in ('redirect','images') or not 5<=seconds<=120:raise ValueError('Elige redirección o imágenes y de 5 a 120 segundos')
        value=destination(url) if mode=='redirect' else None
        kind,data=image_setting(image or url) if mode=='images' else (None,None)
        if mode=='images' and not kind:value=data
        with self.lock:
            if len(self.jobs)>=8 and dev.mac not in self.jobs:raise ValueError('Máximo ocho pruebas HTTP simultáneas')
            if self.server is None:
                self.server=_Server((self.bind,0),_Handler);self.server.manager=self
                self.port=self.server.server_port
                self.thread=threading.Thread(target=self.server.serve_forever,daemon=True,name='http-tricks');self.thread.start()
            self.jobs[dev.mac]={'ip':dev.ip,'mode':mode,'url':value,'image_type':kind,'image':data if kind else None,
                                'deadline':time.monotonic()+seconds,'expires_at':time.time()+seconds,'token':uuid.uuid4().hex}
            try:result=self.controller.http_trick(dev.ip,dev.mac,self.port,seconds)
            except Exception as exc:
                self.jobs.pop(dev.mac,None)
                try:self.controller.restore(dev.mac)
                except Exception:pass
                raise RuntimeError('La preparación HTTP falló; se ha cancelado la prueba: '+str(exc)) from exc
            if not result.get('ok'):
                self.jobs.pop(dev.mac,None)
                raise RuntimeError(result.get('error','No se pudo iniciar la prueba HTTP'))
            return {'ok':True,'expires_at':self.jobs[dev.mac]['expires_at'],'mode':mode}
    def for_peer(self,ip):
        with self.lock:
            return next((dict(job) for job in self.jobs.values() if job['ip']==ip and job['deadline']>time.monotonic()),None)
    def cancel(self,mac,restore=True):
        with self.lock:
            job=self.jobs.pop(mac,None)
        if job and restore and self.controller.status()['victims'].get(mac,{}).get('mode')=='http':self.controller.restore(mac)
    def tick(self):
        victims=self.controller.status()['victims']
        with self.lock:jobs=list(self.jobs.items())
        for mac,job in jobs:
            current=victims.get(mac)
            if job['deadline']<=time.monotonic() or not current or current['mode']!='http' or current['ip']!=job['ip']:
                self.cancel(mac)
    def cancel_all(self):
        with self.lock:macs=list(self.jobs)
        for mac in macs:self.cancel(mac)
    def close(self):
        self.cancel_all()
        if self.server:
            self.server.shutdown();self.server.server_close();self.thread.join(timeout=1)
            self.server=None

import base64
import http.client
import os
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from types import SimpleNamespace
from unittest import mock
from backend import control,db,main
from backend.http_tricks import HTTPTricks,ImageHTML,destination,image_setting,MAX_BODY
from backend.state import Device,State
from backend.netinfo import NetEnv
from tests.test_continuous import FakeController,FakeMeter

MAC='00:11:22:33:44:20'
PNG=base64.b64decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jvQoAAAAASUVORK5CYII=')
DATA='data:image/png;base64,'+base64.b64encode(PNG).decode()


class Origin(BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def do_GET(self):
        if self.path=='/picture':body=PNG;kind='image/png'
        elif self.path=='/large':body=b'x'*(MAX_BODY+1);kind='text/plain'
        else:body=b'<!doctype html><h1>Pagina original</h1><picture><source srcset="old.webp"><img src="old.png" srcset="old@2.png 2x"></picture><script>let x="img";</script>';kind='text/html; charset=utf-8'
        self.send_response(200);self.send_header('Content-Type',kind)
        self.send_header('Content-Length',str(len(body)));self.end_headers()
        try:self.wfile.write(body)
        except OSError:pass


class HTTPProxyTests(unittest.TestCase):
    def setUp(self):
        env=SimpleNamespace(iface='lo0',ip='127.0.0.1',mac='00:11:22:33:44:10',gateway_ip='127.0.0.2')
        self.ctl=FakeController(env);self.dev=Device(MAC,'127.0.0.1',online=True)
        self.manager=HTTPTricks(self.ctl)
        self.origin=ThreadingHTTPServer(('127.0.0.1',0),Origin)
        self.thread=threading.Thread(target=self.origin.serve_forever,daemon=True);self.thread.start()
        self.endpoint=mock.patch.object(self.manager,'origin_endpoint',return_value=('127.0.0.1',self.origin.server_port))
        self.endpoint.start()
    def tearDown(self):
        self.manager.close();self.endpoint.stop()
        self.origin.shutdown();self.origin.server_close();self.thread.join(timeout=1)
    def request(self,path='/',method='GET',headers=None,body=None):
        connection=http.client.HTTPConnection('127.0.0.1',self.manager.port,timeout=3)
        try:
            connection.request(method,path,body=body,headers=headers or {'Host':'origin.example'})
            response=connection.getresponse()
            return response.status,dict(response.getheaders()),response.read()
        finally:connection.close()
    def test_redirect_and_post_never_forward_forms_to_destination(self):
        self.manager.start(self.dev,'redirect','https://fixed.example/path',5)
        status,headers,body=self.request()
        self.assertEqual(status,302);self.assertEqual(headers['Location'],'https://fixed.example/path')
        self.assertEqual(headers['Cache-Control'],'no-store')
        status,headers,_=self.request(method='POST',body=b'password=not-forwarded')
        self.assertEqual(status,303)
        self.manager.origin_endpoint.assert_not_called()
    def test_html_picture_and_image_response_replacement_use_chosen_file(self):
        self.manager.start(self.dev,'images','',5,DATA)
        status,headers,body=self.request()
        self.assertEqual(status,200);self.assertIn(b'Pagina original',body)
        replacement=f'http://127.0.0.1:{self.manager.port}/__netnet_image'.encode()
        self.assertEqual(body.count(replacement),2);self.assertNotIn(b'old.png',body)
        self.assertIn(b'let x="img";',body)
        for path in ('/picture','/__netnet_image'):
            status,headers,body=self.request(path)
            self.assertEqual(status,200);self.assertEqual(body,PNG)
            self.assertEqual(headers['Content-Type'],'image/png')
    def test_url_image_rewrite_and_image_redirect(self):
        self.manager.start(self.dev,'images','https://images.example/troll.png',5)
        status,headers,body=self.request()
        self.assertIn(b'https://images.example/troll.png',body)
        status,headers,body=self.request('/picture')
        self.assertEqual(status,302);self.assertEqual(headers['Location'],'https://images.example/troll.png')
    def test_connect_bad_host_large_body_and_large_response_are_rejected(self):
        self.manager.start(self.dev,'images','https://images.example/troll.png',5)
        self.assertEqual(self.request('origin.example:443','CONNECT')[0],405)
        self.assertEqual(self.request(headers={'Host':'origin.example:8787'})[0],400)
        self.assertEqual(self.request(headers={'Host':'origin.example','Content-Length':str(MAX_BODY+1)})[0],413)
        self.assertEqual(self.request('/large')[0],502)
        self.assertIsNone(self.manager.for_peer('192.168.0.99'))
    def test_expiry_cancel_and_failed_pf_leave_no_job(self):
        self.manager.start(self.dev,'redirect','https://fixed.example/',5)
        with mock.patch('time.monotonic',return_value=time.monotonic()+6):
            self.assertIsNone(self.manager.for_peer(self.dev.ip));self.manager.tick()
        self.assertEqual(self.ctl.victims,{})
        self.manager.start(self.dev,'redirect','https://fixed.example/',5)
        self.manager.cancel_all();self.assertIsNone(self.manager.for_peer(self.dev.ip))
        with mock.patch.object(self.ctl,'http_trick',return_value={'ok':False,'error':'PF failed'}):
            with self.assertRaisesRegex(RuntimeError,'PF failed'):self.manager.start(self.dev,'redirect','https://fixed.example/',5)
        self.assertEqual(self.manager.jobs,{})


class HTTPValidationTests(unittest.TestCase):
    def test_html_rewrite_cannot_amplify_beyond_memory_limit(self):
        parser=ImageHTML('https://image.example/'+'x'*4000)
        with self.assertRaises(ValueError):parser.feed('<img>'*1000)
        self.assertLess(sum(map(len,parser.parts)),MAX_BODY+1)

    def test_url_and_image_validation(self):
        for value in ('javascript:alert(1)','https://user:password@example.com','https://example.com/\r\nInjected: yes','file:///tmp/test'):
            with self.assertRaises(ValueError):destination(value)
        self.assertEqual(image_setting(DATA),( 'image/png',PNG))
        with self.assertRaises(ValueError):image_setting('data:image/svg+xml;base64,PHN2Zz4=')
        with self.assertRaises(ValueError):image_setting('data:image/png;base64,=====')
        with self.assertRaises(ValueError):image_setting('data:image/png;base64,'+'a'*(3*1024*1024))
    def test_origin_resolver_rejects_local_metadata_and_netnet(self):
        manager=HTTPTricks(SimpleNamespace(env=SimpleNamespace(ip='192.168.0.13')))
        for ip in ('127.0.0.1','169.254.169.254','0.0.0.0','224.0.0.1','192.168.0.13'):
            with mock.patch.object(socket,'getaddrinfo',return_value=[(2,1,6,'',(ip,80))]):
                with self.assertRaises(ValueError):manager.origin_endpoint('origin.example')
    def test_pf_rules_are_limited_to_target_http_and_anchor(self):
        ctl=control.Controller(SimpleNamespace(iface='en0',ip='192.168.0.13',mac='x',gateway_ip='192.168.0.1'))
        ctl.victims={MAC:{'ip':'192.168.0.12','mode':'http','http_port':51234},
                     'other':{'ip':'192.168.0.20','mode':'limit','pipe':62000}}
        ctl._pf_enabled=True;loaded=[]
        def run(command,**kwargs):
            if '-f' in command:
                self.assertIn(control.PF_ANCHOR,command)
                with open(command[-1]) as handle:loaded.append(handle.read())
            return subprocess.CompletedProcess(command,0,'','')
        with mock.patch.object(control,'_run',side_effect=run):self.assertTrue(ctl._apply_pf())
        self.assertIn('rdr pass on en0 inet proto tcp from 192.168.0.12 to any port 80 -> 192.168.0.13 port 51234',loaded[0])
        self.assertNotIn('443',loaded[0]);self.assertNotIn('inet6',loaded[0])
        self.assertIn('dummynet in quick from 192.168.0.20',loaded[0])
    def test_transition_from_http_removes_redirection_and_expiry_restores(self):
        env=SimpleNamespace(iface='en0',ip='192.168.0.13',mac='x',gateway_ip='192.168.0.1')
        ctl=FakeController(env)
        with mock.patch.object(ctl,'_apply_pf',return_value=True) as apply:
            ctl.http_trick('192.168.0.12',MAC,51234,5)
            ctl.watch('192.168.0.12',MAC)
            self.assertEqual(ctl.victims[MAC]['mode'],'watch');self.assertEqual(apply.call_count,2)
            ctl.http_trick('192.168.0.12',MAC,51234,5)
            with mock.patch('time.monotonic',return_value=time.monotonic()+6):ctl.expire_targets()
        self.assertEqual(ctl.victims,{})


class HTTPAPIRecoveryTests(unittest.TestCase):
    def test_expiry_returns_to_continuous_and_panic_does_not_reactivate(self):
        from backend.continuous import ContinuousMap
        from backend.guard import GatewayGuard
        env=NetEnv('en0','127.0.0.1','00:11:22:33:44:10','0xffffff00','127.0.0.0/24','127.0.0.2')
        state=State();state.set_env(env);dev=Device(MAC,'127.0.0.20',online=True);state.devices[MAC]=dev
        ctl=FakeController(env);usage=FakeMeter('en0',env.mac);guard=GatewayGuard()
        manager=HTTPTricks(ctl);continuous=ContinuousMap(state,ctl,usage,guard)
        old_path,old_local=db._DB_PATH,db._local
        try:
            with tempfile.TemporaryDirectory() as tmp:
                db._DB_PATH=os.path.join(tmp,'test.db');db._local=threading.local();db.init()
                with mock.patch.multiple(main,STATE=state,CTL=ctl,METER=usage,HTTP_TRICKS=manager,CONTINUOUS=continuous,EXPERIMENTS=None,GUARD=guard),mock.patch.object(main,'_require_root'):
                    continuous.start();continuous.reconcile()
                    main.api_http_trick(MAC,'redirect','https://fixed.example',5,None)
                    self.assertEqual(dev.action,'http')
                    with mock.patch('time.monotonic',return_value=time.monotonic()+6):main._reap_expired()
                    self.assertEqual(dev.action,'observe');self.assertEqual(manager.jobs,{})
                    main.api_http_trick(MAC,'images','https://image.example/test.png',5,None)
                    main.api_panic();main._reap_expired()
                    self.assertFalse(continuous.enabled);self.assertEqual(manager.jobs,{})
                    self.assertEqual(ctl.victims,{})
                db._local.conn.close()
        finally:
            manager.close();db._DB_PATH,db._local=old_path,old_local


if __name__=='__main__':unittest.main()

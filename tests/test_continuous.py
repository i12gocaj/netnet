import os
import socket
import ssl
import struct
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from backend import domains, lab, meter, neighbors, recon, main
from backend.continuous import ContinuousMap
from backend.control import Controller
from backend.guard import GatewayGuard
from backend.netinfo import NetEnv
from backend.state import Device, State


class FakeController(Controller):
    def ensure_gw_mac(self): return '00:11:22:33:44:01'
    def _enable_forwarding(self): return True
    def _disable_forwarding(self): pass
    def _configure_pipe(self,*a): return True
    def _apply_pf(self): return True
    def _teardown_pf(self): pass
    def _delete_pipes(self,*a): pass
    def _send_poison(self,*a): return True
    def _send_heal(self,*a): pass
    def start(self): pass


class FakeMeter(meter.Meter):
    def _start_sniffer(self): return True


def hello(name='video.example',ech=False):
    name=name.encode();entry=b'\0'+len(name).to_bytes(2,'big')+name
    sni=len(entry).to_bytes(2,'big')+entry
    extensions=b'\0\0'+len(sni).to_bytes(2,'big')+sni
    if ech: extensions+=b'\xfe\x0d\0\x01\0'
    body=b'\x03\x03'+bytes(32)+b'\0'+b'\0\x02\x13\x01'+b'\x01\0'+len(extensions).to_bytes(2,'big')+extensions
    handshake=b'\x01'+len(body).to_bytes(3,'big')+body
    return b'\x16\x03\x01'+len(handshake).to_bytes(2,'big')+handshake


class DomainTests(unittest.TestCase):
    def test_real_ssl_clienthello_and_fragmented_tcp_are_identified(self):
        incoming,outgoing=ssl.MemoryBIO(),ssl.MemoryBIO()
        connection=ssl.create_default_context().wrap_bio(incoming,outgoing,server_side=False,server_hostname='video.example')
        try:connection.do_handshake()
        except ssl.SSLWantReadError:pass
        payload=outgoing.read()
        self.assertEqual(domains.tls_sni(payload),(True,'video.example'))
        hints=domains.DomainHints();key=('10.0.0.2','1.1.1.1',50000,443,'TCP')
        hints.tcp(key,100,payload[:15]);hints.tcp(key,140,payload[40:]);hints.tcp(key,115,payload[15:40])
        self.assertEqual(hints.lookup(*key)[0],['video.example'])
        self.assertEqual(hints.streams,{})

    def test_ech_outer_name_is_not_presented_as_browsed_site(self):
        self.assertEqual(domains.tls_sni(hello(ech=True)),(True,None))
        self.assertEqual(domains.tls_sni(hello()),(True,'video.example'))
        self.assertEqual(domains.tls_sni(hello()[:10]),(False,None))

    def test_http_host_is_direct_evidence_and_tuple_reuse_clears_it(self):
        hints=domains.DomainHints();key=('10.0.0.2','1.1.1.1',50000,80,'TCP')
        hints.tcp(key,10,b'GET /private?token=secret HTTP/1.1\r\nHost: example.com\r\n\r\n')
        self.assertEqual(hints.lookup(*key),(['example.com'],'HTTP Host','observado'))
        self.assertNotIn('secret',repr(hints.__dict__))
        hints.tcp(key,0,b'',reset=True)
        self.assertEqual(hints.lookup(*key)[0],[])

    def test_dns_requires_matching_query_supports_cname_and_keeps_cdn_candidates(self):
        from scapy.layers.dns import DNS,DNSQR,DNSRR
        hints=domains.DomainHints()
        def exchange(name,identifier):
            query=DNS(id=identifier,qd=DNSQR(qname=name))
            answer=DNS(id=identifier,qr=1,qd=DNSQR(qname=name),an=[DNSRR(rrname=name,type='CNAME',ttl=60,rdata='edge.example'),DNSRR(rrname='edge.example',type='A',ttl=60,rdata='1.1.1.1'),DNSRR(rrname='unrelated.example',type='A',ttl=60,rdata='2.2.2.2')])
            hints.dns('8.8.8.8','10.0.0.2',53,50000,bytes(answer))
            self.assertEqual(hints.lookup('10.0.0.2','1.1.1.1',1,443,'TCP')[0],[] if identifier==1 else ['video.example'])
            hints.dns('10.0.0.2','8.8.8.8',50000,53,bytes(query))
            hints.dns('8.8.8.8','10.0.0.2',53,50000,bytes(answer))
        exchange('video.example',1);exchange('music.example',2)
        self.assertEqual(hints.lookup('10.0.0.2','1.1.1.1',1,443,'TCP'),(['music.example','video.example'],'DNS','candidato'))
        self.assertEqual(hints.lookup('10.0.0.2','2.2.2.2',1,443,'TCP')[0],[])
        with mock.patch.object(domains.time,'time',return_value=time.time()+61):
            self.assertEqual(hints.lookup('10.0.0.2','1.1.1.1',1,443,'TCP')[0],[])

    def test_streams_and_dns_caches_are_bounded(self):
        hints=domains.DomainHints()
        for port in range(300):hints.tcp(('a','b',port,443,'TCP'),0,b'\x16\x03')
        self.assertLessEqual(len(hints.streams),256)
        for value in (b'\xff',b'',b'1.1.1.1',b'bad name.example',b'example.com/path'):
            self.assertIsNone(domains.hostname(value))


class ContinuousTests(unittest.TestCase):
    def setUp(self):
        self.state=State();self.state.set_env(NetEnv('en0','10.0.0.10','00:11:22:33:44:10','','10.0.0.0/24','10.0.0.1'))
        self.d=Device('00:11:22:33:44:20','10.0.0.20',online=True)
        self.state.devices={self.d.mac:self.d}
        self.ctl=FakeController(self.state.env);self.usage=FakeMeter('en0',self.state.env.mac)
        self.guard=GatewayGuard();self.monitor=ContinuousMap(self.state,self.ctl,self.usage,self.guard)
        self.addCleanup(self.usage.clear)

    def test_permanent_watch_has_no_ttl_and_pause_preserves_individual_control(self):
        self.monitor.start();self.monitor.reconcile()
        self.assertEqual(self.d.action,'observe');self.assertIsNone(self.d.expires_at)
        self.assertIsNone(self.ctl.victims[self.d.mac]['deadline'])
        self.ctl.limit(self.d.ip,self.d.mac,1000);self.d.action='limit'
        self.usage.add(self.d.ip,owner='control')
        self.monitor.pause()
        self.assertEqual(self.ctl.victims[self.d.mac]['mode'],'limit')
        self.assertIn(self.d.ip,self.usage.active)
        self.assertFalse(self.d.observing)

    def test_pause_restores_owned_watch_and_resume_adds_new_devices(self):
        self.monitor.start();self.monitor.reconcile();self.monitor.pause()
        self.assertEqual(self.ctl.victims,{})
        other=Device('00:11:22:33:44:30','10.0.0.30',online=True)
        self.state.devices[other.mac]=other
        self.monitor.start()
        with mock.patch('backend.continuous.time.monotonic',return_value=100):self.monitor.reconcile()
        with mock.patch('backend.continuous.time.monotonic',return_value=101):self.monitor.reconcile()
        self.assertEqual(set(self.ctl.victims),{self.d.mac,other.mac})

    def test_individual_measurement_expiry_does_not_remove_continuous_reference(self):
        self.monitor.start();self.monitor.reconcile();self.usage.add(self.d.ip)
        self.usage.remove(self.d.ip,owner='control',preserve=True)
        self.assertIn(self.d.ip,self.usage.active)
        self.monitor.pause();self.assertNotIn(self.d.ip,self.usage.active)

    def test_gateway_and_self_are_never_intercepted(self):
        own=Device(self.state.env.mac,self.state.env.ip,is_self=True)
        gateway=Device('00:11:22:33:44:01','10.0.0.1',is_gateway=True)
        self.state.devices={own.mac:own,gateway.mac:gateway}
        self.monitor.start();self.monitor.reconcile()
        self.assertEqual(self.ctl.victims,{})
        self.assertEqual(self.usage.active,{own.ip,gateway.ip})

    def test_ip_reassignment_drops_previous_domains_and_totals(self):
        self.usage.set_identity(self.d.ip,self.d.mac)
        self.usage._total[self.d.ip]=[100,200]
        self.usage._flows[self.d.ip]={'fake':{'bytes':10}}
        self.usage.set_identity(self.d.ip,'00:11:22:33:44:99')
        self.assertNotIn(self.d.ip,self.usage._flows)
        self.assertNotIn(self.d.ip,self.usage._total)

    def test_ipv6_capture_and_domain_filters_work(self):
        from scapy.layers.inet6 import IPv6
        from scapy.layers.inet import TCP
        from scapy.layers.l2 import Ether
        ip='fd00::20';self.usage.active.add(ip);self.usage.set_identity(ip,self.d.mac)
        packet=Ether(src=self.d.mac,dst=self.state.env.mac)/IPv6(src=ip,dst='2606:4700::1111')/TCP(sport=50000,dport=443,seq=1)/hello()
        self.usage._on_pkt(packet)
        rows=self.usage.map_snapshot(domain='video.example')['flows']
        self.assertEqual(rows[0]['ip_version'],6);self.assertEqual(rows[0]['domains'],['video.example'])
        self.assertEqual(self.usage.map_snapshot(domain='missing.example')['flows'],[])


class ExperimentTests(unittest.TestCase):
    def setUp(self):
        self.d=Device('00:11:22:33:44:20','10.0.0.20')
        self.ctl=FakeController(SimpleNamespace(iface='en0',mac='00:11:22:33:44:10',gateway_ip='10.0.0.1'))
        self.manager=lab.Experiments(self.ctl)

    def test_custom_chaos_transitions_and_expires_without_browser(self):
        steps=[{'profile':'normal','seconds':2},{'profile':'pause','seconds':2},{'profile':'lag','seconds':2}]
        with mock.patch('time.monotonic',return_value=100):self.manager.start(self.d,'chaos',8,steps)
        with mock.patch('time.monotonic',return_value=102.1):self.manager.tick()
        self.assertEqual(self.ctl.victims[self.d.mac]['mode'],'kick')
        with mock.patch('time.monotonic',return_value=104.1):self.manager.tick()
        self.assertEqual(self.ctl.victims[self.d.mac]['mode'],'limit')
        with mock.patch('time.monotonic',return_value=108.1):self.manager.tick()
        self.assertEqual(self.ctl.victims,{})

    def test_wave_and_bursts_change_shaping_parameters(self):
        with mock.patch.object(self.ctl,'_configure_pipe',return_value=True) as configure:
            with mock.patch('time.monotonic',return_value=100):self.manager.start(self.d,'wave',30)
            with mock.patch('time.monotonic',return_value=108.1):self.manager.tick()
            self.assertEqual(configure.call_args.args[2],250)
            self.manager.cancel_all();self.ctl.restore(self.d.mac)
            with mock.patch('time.monotonic',return_value=100):self.manager.start(self.d,'bursts',20)
            with mock.patch('time.monotonic',return_value=108.1):self.manager.tick()
            self.assertEqual(configure.call_args.args[3],20)

    def test_invalid_custom_steps_do_not_change_controller(self):
        for steps in ([],[{'seconds':1}],[{'seconds':2,'loss_pct':float('nan')}],[{'seconds':60}]*3,[{'seconds':2,'command':'bad'}]):
            with self.assertRaises(ValueError):self.manager.start(self.d,'chaos',30,steps)
        self.assertEqual(self.ctl.victims,{})

    def test_normal_step_removes_old_pipe_and_cancel_prevents_reapplication(self):
        with mock.patch('time.monotonic',return_value=100):self.manager.start(self.d,'chaos',20,[{'profile':'lag','seconds':2},{'profile':'normal','seconds':2}])
        self.assertTrue(self.ctl._pipe_for)
        with mock.patch('time.monotonic',return_value=102.1):self.manager.tick()
        self.assertEqual(self.ctl._pipe_for,{})
        self.manager.cancel_all();self.ctl.panic()
        with mock.patch('time.monotonic',return_value=110):self.manager.tick()
        self.assertEqual(self.ctl.victims,{})


class ConflictIPv6Tests(unittest.TestCase):
    def test_duplicate_ip_guard_expires_without_radar(self):
        guard=GatewayGuard()
        rows=[SimpleNamespace(ip='10.0.0.2',mac=mac,confirmed=True) for mac in ('00:11:22:33:44:20','00:11:22:33:44:30')]
        guard.observe_neighbors(rows);self.assertTrue(guard.conflicted('10.0.0.2'))
        with mock.patch('backend.guard.time.time',return_value=time.time()+91):
            self.assertFalse(guard.conflicted('10.0.0.2'))

    def test_darwin_ipv6_linklocal_scope_is_normalized(self):
        dst=bytearray(28);dst[0:2]=bytes([28,30]);dst[8:24]=socket.inet_pton(socket.AF_INET6,'fe80:4::20')
        link=bytes([20,18,4,0,6,0,6,0])+bytes.fromhex('001122334455')+bytes(6)
        header=bytearray(neighbors.HEADER_SIZE);struct.pack_into('=HBBH',header,0,len(header)+len(dst)+len(link),5,4,4);struct.pack_into('=II',header,8,0x400,3)
        self.assertEqual(neighbors.parse_routes(bytes(header)+bytes(dst)+link),[('fe80::20','00:11:22:33:44:55',4)])


if __name__=='__main__':unittest.main()

class DetectiveTests(unittest.TestCase):
    def test_http_probe_reads_real_headers_and_title_without_following_redirect(self):
        visited=[]
        class Handler(BaseHTTPRequestHandler):
            server_version='OpenWrt'
            def log_message(self,*args): pass
            def do_GET(self):
                visited.append(self.path)
                self.send_response(200);self.end_headers()
                self.wfile.write(b'<title>FRITZ!Box &amp; home</title>')
        server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            result=recon.http_probe('127.0.0.1',server.server_port)
            self.assertEqual(result['title'],'FRITZ!Box & home');self.assertIn('OpenWrt',result['server'])
            self.assertEqual(visited,['/'])
        finally:server.shutdown();server.server_close();thread.join(timeout=2)

    def test_detective_keeps_probe_errors_as_evidence_and_does_not_guess_product(self):
        with mock.patch.object(recon.socket,'create_connection',side_effect=OSError('closed')):
            result=recon.inspect('127.0.0.1',[{'port':443}])
        self.assertEqual(result['product_hints'],[])
        self.assertEqual(result['signals'][0]['error'],'closed')

class TLSInspectorTests(unittest.TestCase):
    def test_self_signed_certificate_is_read_as_unverified_metadata(self):
        import subprocess
        with tempfile.TemporaryDirectory() as temp:
            cert=os.path.join(temp,'cert.pem');key=os.path.join(temp,'key.pem')
            subprocess.run(['/usr/bin/openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=Synology.local','-keyout',key,'-out',cert],capture_output=True,check=True)
            context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain(cert,key)
            listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen(1);listener.settimeout(3)
            def serve():
                try:
                    conn,_=listener.accept()
                    with context.wrap_socket(conn,server_side=True): pass
                finally:listener.close()
            thread=threading.Thread(target=serve,daemon=True);thread.start()
            result=recon.tls_probe('127.0.0.1',listener.getsockname()[1]);thread.join(3)
            self.assertFalse(result['verified']);self.assertEqual(len(result['certificate_sha256']),64)
            self.assertIn('Synology.local',result['certificate'])

class ContinuousFailureTests(unittest.TestCase):
    def test_failed_capture_pauses_and_releases_indefinite_interception(self):
        state=State();state.set_env(NetEnv('en0','10.0.0.10','00:11:22:33:44:10','','10.0.0.0/24','10.0.0.1'))
        d=Device('00:11:22:33:44:20','10.0.0.20');state.devices[d.mac]=d
        ctl=FakeController(state.env);usage=FakeMeter('en0',state.env.mac);monitor=ContinuousMap(state,ctl,usage,GatewayGuard())
        monitor.start();monitor.reconcile()
        usage._sniffer=SimpleNamespace(exception=RuntimeError('lost BPF'),stop=lambda:None)
        monitor.reconcile()
        self.assertFalse(monitor.enabled);self.assertEqual(ctl.victims,{})
        self.assertIn('lost BPF',monitor.error)

    def test_lost_ip_association_cancels_dynamic_job(self):
        d=Device('00:11:22:33:44:20','10.0.0.20')
        ctl=FakeController(SimpleNamespace(iface='en0',mac='00:11:22:33:44:10',gateway_ip='10.0.0.1'))
        manager=lab.Experiments(ctl);manager.start(d,'chaos',30)
        d.address_current=False;manager.tick();d.address_current=True;manager.tick()
        self.assertEqual(manager.jobs,{});self.assertEqual(ctl.victims,{})

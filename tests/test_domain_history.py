"""Registro real en SQLite, atribución por MAC y errores de escritura."""
import asyncio
import os
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest import mock
from starlette.requests import Request
from backend import db, main, meter
from backend.domain_history import DomainHistory
from tests.test_continuous import hello

MAC = '00:11:22:33:44:20'
OTHER = '00:11:22:33:44:30'


class DomainHistoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old_path, self.old_local = db._DB_PATH, db._local
        db._DB_PATH = os.path.join(self.tmp.name,'domains.db')
        db._local = threading.local()
        db.init()
        self.history = DomainHistory()

    def tearDown(self):
        db._local.conn.close()
        db._DB_PATH, db._local = self.old_path, self.old_local
        self.tmp.cleanup()

    def test_dedup_sources_times_and_reopen(self):
        self.history.record(MAC,['VIDEO.Example.'],'DNS','UDP',10)
        self.history.record(MAC,['video.example'],'TLS SNI','TCP',20)
        self.history.flush()
        self.history.record(MAC,['video.example'],'HTTP Host','TCP',15)
        self.history.flush()
        db._local.conn.close();del db._local.conn
        db.init()  # Simula reinicio y migración idempotente.
        data=db.list_domains()
        self.assertEqual(data['total'],1)
        row=data['domains'][0]
        self.assertEqual((row['first_seen'],row['last_seen']),(10,20))
        self.assertEqual(row['sources'],['DNS','TLS SNI','HTTP Host'])
        self.assertEqual(row['protocols'],['TCP','UDP'])
        self.assertEqual(row['confidence'],'observado')
        self.assertFalse(any('ip' in key for key in row))

    def test_per_device_filters_candidates_and_literal_query(self):
        self.history.record(MAC,['same.example','percent_test.example'],'DNS','UDP',10)
        self.history.record(OTHER,['same.example'],'TLS SNI','TCP',20)
        self.history.flush()
        self.assertEqual(db.list_domains(domain='same.example')['total'],2)
        self.assertEqual(db.list_domains(device=MAC)['total'],2)
        self.assertEqual(db.list_domains(evidence='candidate')['total'],2)
        self.assertEqual(db.list_domains(evidence='observed',protocol='TCP')['total'],1)
        self.assertEqual(db.list_domains(domain='%')['total'],0)
        self.assertEqual(db.list_domains(domain='_')['total'],1)
        self.assertEqual(db.list_domains(domain="' OR 1=1 --")['total'],0)
        first=db.list_domains(limit=1)['domains'][0]
        second=db.list_domains(limit=1,offset=1)['domains'][0]
        self.assertNotEqual((first['mac'],first['domain']),(second['mac'],second['domain']))

    def test_clear_device_removes_pending_without_resurrection(self):
        for mac in (MAC,OTHER):self.history.record(mac,['old.example'],'TLS SNI','TCP',10)
        self.history.flush()
        for mac in (MAC,OTHER):self.history.record(mac,['pending.example'],'DNS','UDP',20)
        self.assertEqual(self.history.clear(MAC),1)
        self.history.flush()
        self.assertEqual(db.list_domains(device=MAC)['total'],0)
        self.assertEqual(db.list_domains(device=OTHER)['total'],2)
        self.history.record(MAC,['new.example'],'HTTP Host','TCP',30)
        self.history.flush()
        self.assertEqual(db.list_domains(device=MAC)['domains'][0]['domain'],'new.example')
        self.assertEqual(self.history.clear(),3)

    def test_failed_flush_retries_and_preserves_concurrent_newer_data(self):
        self.history.record(MAC,['video.example'],'DNS','UDP',10)
        def fail(rows):
            self.history.record(MAC,['video.example'],'TLS SNI','TCP',20)
            raise sqlite3.OperationalError('database is locked')
        with mock.patch.object(db,'save_domains',side_effect=fail):self.history.flush()
        self.assertIn('locked',self.history.status()['error'])
        self.history.flush()
        row=db.list_domains()['domains'][0]
        self.assertEqual((row['first_seen'],row['last_seen']),(10,20))
        self.assertEqual(row['sources'],['DNS','TLS SNI'])
        self.assertIsNone(self.history.status()['error'])

    def test_queue_is_bounded_and_invalid_names_are_not_stored(self):
        history=DomainHistory(max_pending=2)
        history.record(MAC,['one.example','two.example','three.example'],'TLS SNI','TCP')
        self.assertEqual(history.status()['pending'],2)
        self.assertEqual(history.status()['discarded'],1)
        history.record('unknown',['four.example'],'TLS SNI','TCP')
        history.record(MAC,['192.0.2.1','http://url.example/','<script>.example'],'TLS SNI','TCP')
        history.flush()
        self.assertEqual(db.list_domains()['total'],2)

    def test_real_packet_metadata_saved_without_ui_and_ip_reassignment_separates_macs(self):
        from scapy.layers.l2 import Ether
        from scapy.layers.inet import IP,TCP
        usage=meter.Meter('en0','00:11:22:33:44:10',history=self.history)
        ip='10.0.0.20';usage.active.add(ip);usage.set_identity(ip,MAC)
        def packet(mac,name,port):
            return Ether(src=mac,dst=usage.local_mac)/IP(src=ip,dst='192.0.2.42')/TCP(sport=port,dport=443,seq=1)/hello(name)
        with mock.patch.object(db,'save_domains') as writer:
            usage._on_pkt(packet(MAC,'old.example',50000))
            writer.assert_not_called()  # BPF no escribe SQLite.
        usage.set_identity(ip,OTHER)
        usage._on_pkt(packet(OTHER,'new.example',50001))
        usage.clear()  # Pausar/cerrar vacía la cola, conserva el registro.
        self.assertEqual(db.list_domains(device=MAC)['domains'][0]['domain'],'old.example')
        self.assertEqual(db.list_domains(device=OTHER)['domains'][0]['domain'],'new.example')

    def test_writer_runs_without_browser_or_rate_loop(self):
        self.history.start()
        try:
            self.history.record(MAC,['background.example'],'TLS SNI','TCP')
            deadline=time.monotonic()+3
            while time.monotonic()<deadline and not db.list_domains()['total']:time.sleep(.03)
            self.assertEqual(db.list_domains()['total'],1)
        finally:self.history.stop()
        self.assertFalse(self.history._worker.is_alive())

    def test_api_reads_saved_records_with_no_meter_and_radar_is_removed(self):
        self.history.record(MAC,['offline.example'],'TLS SNI','TCP')
        with mock.patch.object(main,'HISTORY',self.history),mock.patch.object(main,'METER',None):
            self.assertEqual(main.api_domains()['domains'][0]['domain'],'offline.example')
            main.api_domains_clear(device=MAC)
            self.assertEqual(main.api_domains()['total'],0)
        self.assertFalse(any('/api/radar' in route.path for route in main.app.routes))

    def test_history_and_inventory_share_the_same_private_device_name(self):
        from backend.netinfo import NetEnv
        from backend.scanner import Seen
        from backend.state import State
        mac='6e:63:b9:22:2d:5c';state=State()
        state.set_env(NetEnv('en0','192.168.1.10','00:11:22:33:44:10','255.255.255.0','192.168.1.0/24','192.168.1.1'))
        state.update_from_scan([Seen('192.168.1.21',mac)])
        self.history.record(mac,['device.example'],'TLS SNI','TCP')
        with mock.patch.object(main,'STATE',state),mock.patch.object(main,'HISTORY',self.history):
            inventory=state.snapshot()['devices'][0]
            saved=main.api_domains()['domains'][0]
        self.assertEqual(saved['device_name'],inventory['name'])
        self.assertEqual(saved['device_name'],'Dispositivo 22:2d:5c')
        self.assertEqual(saved['mac'],inventory['mac'])

    def test_history_cannot_be_read_over_lan_even_in_monitor_mode(self):
        async def check():
            request=Request({'type':'http','method':'GET','path':'/api/domains','headers':[],
                             'client':('192.168.0.12',4321)})
            next_handler=mock.AsyncMock()
            response=await main._no_cache(request,next_handler)
            self.assertEqual(response.status_code,403)
            next_handler.assert_not_called()
        asyncio.run(check())

    def test_migration_preserves_existing_device_metadata(self):
        db.set_alias(MAC,'Mi dispositivo');db.set_trusted(MAC,True)
        db._conn().execute('DROP TABLE domain_observations');db._conn().commit()
        db.init()
        self.assertEqual(db.get_meta()[MAC]['alias'],'Mi dispositivo')
        self.assertEqual(db.get_meta()[MAC]['trusted'],1)
        self.assertEqual(db.list_domains()['total'],0)
        self.assertEqual(os.stat(db._DB_PATH).st_mode & 0o777,0o600)


if __name__=='__main__':unittest.main()

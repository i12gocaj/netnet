import os
import tempfile
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")

from backend import db, discover, main, meter, scanner
from backend.control import Controller
from backend.state import Device, State


class SafeDiscoveryTests(unittest.TestCase):
    def test_ssdp_location_must_stay_on_responder(self):
        self.assertTrue(discover._safe_location("192.168.1.20", "http://192.168.1.20/device.xml"))
        self.assertFalse(discover._safe_location("192.168.1.20", "http://127.0.0.1/admin"))
        self.assertFalse(discover._safe_location("192.168.1.20", "http://user@192.168.1.20/x"))


class ScannerBoundsTests(unittest.TestCase):
    def test_large_subnet_is_bounded_around_local_host(self):
        hosts = scanner._bounded_hosts("10.20.0.0/16", "10.20.200.25")
        self.assertLessEqual(len(hosts), scanner.MAX_ACTIVE_SCAN_HOSTS)
        self.assertIn("10.20.200.25", hosts)
        self.assertTrue(all(ip.startswith(("10.20.200.", "10.20.201.")) for ip in hosts))

    def test_passive_cycle_does_not_emit_active_probes(self):
        with mock.patch.object(scanner, "has_root", return_value=True), \
             mock.patch.object(scanner, "arp_scan") as arp_scan, \
             mock.patch.object(scanner, "read_arp_table", return_value=[]):
            result = scanner.scan("192.168.1.0/24", "en0", active=False)
        self.assertEqual(result, [])
        arp_scan.assert_not_called()


class DatabaseBatchTests(unittest.TestCase):
    def test_batch_upsert_reports_only_new_devices(self):
        old_path, old_local = db._DB_PATH, db._local
        try:
            with tempfile.TemporaryDirectory() as tmp:
                db._DB_PATH = os.path.join(tmp, "test.db")
                db._local = threading.local()
                db.init()
                rows = [
                    ("00:00:00:00:00:01", "Uno", 1.0),
                    ("00:00:00:00:00:02", "Dos", 1.0),
                ]
                self.assertEqual(db.upsert_devices(rows), {row[0] for row in rows})
                self.assertEqual(db.upsert_devices(rows), set())
                self.assertEqual(len(db.get_meta()), 2)
                db._local.conn.close()
        finally:
            db._DB_PATH, db._local = old_path, old_local


class AuditIsolationTests(unittest.TestCase):
    def test_stopping_global_audit_preserves_individual_watch(self):
        state = State()
        audit = Device(mac="aa", ip="192.168.1.2", action="watch", managed=True)
        individual = Device(mac="bb", ip="192.168.1.3", action="watch", managed=True)
        state.devices = {audit.mac: audit, individual.mac: individual}
        state.set_audit(True, 9999999999, {audit.mac})

        ctl = mock.Mock()
        meter = mock.Mock()
        with mock.patch.object(main, "STATE", state), mock.patch.object(main, "CTL", ctl), mock.patch.object(main, "METER", meter):
            stopped = main._stop_audit()

        self.assertEqual(stopped, 1)
        ctl.restore.assert_called_once_with("aa")
        self.assertEqual(individual.action, "watch")
        self.assertTrue(individual.managed)


class ControllerPacingTests(unittest.TestCase):
    def test_deferred_watch_does_not_emit_immediate_arp(self):
        env = SimpleNamespace(iface="en0", mac="00:11:22:33:44:55", gateway_ip="192.168.1.1")
        ctl = Controller(env)
        with mock.patch.object(ctl, "ensure_gw_mac", return_value="00:aa:bb:cc:dd:ee"), \
             mock.patch.object(ctl, "_enable_forwarding", return_value=True), \
             mock.patch.object(ctl, "start"), \
             mock.patch.object(ctl, "_send_poison") as poison:
            result = ctl.watch("192.168.1.2", "aa:bb:cc:dd:ee:ff", immediate=False)
        self.assertTrue(result["ok"])
        poison.assert_not_called()


class SpeedtestTests(unittest.TestCase):
    def test_ramp_stops_after_two_long_samples(self):
        calls = []

        def request(size):
            calls.append(size)
            if size == 0:
                return 0, 0.02, 0.02
            duration = 1.2 if size == 1_000_000 else 0.2
            return size, duration, 0.02

        with mock.patch.object(main, "_speedtest_request", side_effect=request):
            result = main._speedtest()

        self.assertTrue(result["ok"])
        self.assertEqual(calls.count(1_000_000), 2)
        self.assertNotIn(10_000_000, calls)
        self.assertGreater(result["down_mbps"], 0)
        self.assertEqual(result["latency_ms"], 20.0)


class MeterTests(unittest.TestCase):
    def test_retarget_keeps_accumulated_usage(self):
        usage = meter.Meter("en0")
        usage.active.add("192.168.1.2")
        usage._acc["192.168.1.2"] = [10, 20]
        usage._total["192.168.1.2"] = [100, 200]
        usage.rates["192.168.1.2"] = {"rx_bps": 1, "tx_bps": 2}

        usage.retarget("192.168.1.2", "192.168.1.22")

        self.assertNotIn("192.168.1.2", usage.active)
        self.assertEqual(usage._total["192.168.1.22"], [100, 200])


if __name__ == "__main__":
    unittest.main()

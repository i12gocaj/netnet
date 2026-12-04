"""Regresiones de presencia, DHCP, identidad, persistencia y acciones nuevas."""
import os
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from unittest import mock

from fastapi import HTTPException

from backend import db, discover, main, oui, scanner
from backend.diagnostics import diagnose
from backend.identity import classify
from backend.netinfo import NetEnv
from backend.state import Device, State


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old_path, self.old_local = db._DB_PATH, db._local
        db._DB_PATH = os.path.join(self.tmp.name, "inventory.db")
        db._local = threading.local()
        db.init()
        self.state = State()
        self.state.set_env(NetEnv("en0", "192.168.1.10", "00:11:22:33:44:10",
                                 "0xffffff00", "192.168.1.0/24", "192.168.1.1"))
        self.mac = "00:11:22:33:44:20"
        self.ip = "192.168.1.20"

    def tearDown(self):
        db._local.conn.close()
        db._DB_PATH, db._local = self.old_path, self.old_local
        self.tmp.cleanup()

    def observe(self, confirmed=True, ip=None, mac=None):
        self.state.update_from_scan([scanner.Seen(ip or self.ip, mac or self.mac,
                                                confirmed=confirmed)])
        return self.state.get(mac or self.mac)

    def test_cached_arp_never_proves_presence_or_keeps_device_online(self):
        d = self.observe(False)
        self.assertFalse(d.online)
        self.assertEqual(d.to_dict()["presence"], "unconfirmed")
        d = self.observe(True)
        last = d.last_seen
        with mock.patch("backend.state.time.time", return_value=last + 181):
            self.observe(False)
        self.assertFalse(d.online)
        self.assertEqual(d.last_seen, last)

    def test_restart_preserves_identity_alias_first_seen_and_offline_inventory(self):
        d = self.observe()
        db.set_alias(self.mac, "Mi impresora")
        db.set_trusted(self.mac, True)
        now = time.time()
        self.state.apply_identity({self.ip: {"signals": [{"source": "mDNS", "name": "LaserJet",
            "model": "Office printer", "services": ["_ipp._tcp"],
            "observed_at": now, "expires_at": now + 120}]}})
        restored = State()
        restored.set_env(self.state.env)
        restored.load_known()
        saved = restored.get(self.mac)
        self.assertFalse(saved.online)
        self.assertEqual(saved.alias, "Mi impresora")
        self.assertTrue(saved.trusted)
        self.assertEqual(saved.first_seen, d.first_seen)
        self.assertEqual(saved.model, "Office printer")
        self.assertEqual(saved.to_dict()["identity"]["type"], "printer")

    def test_ipv6_only_device_keeps_alias_and_trust_when_rediscovered(self):
        rows=[('fe80::20',self.mac,'en0')]
        self.state.apply_ipv6(rows)
        first=self.state.get(self.mac).first_seen
        db.set_alias(self.mac,'Sensor IPv6');db.set_trusted(self.mac,True)
        restored=State();restored.set_env(self.state.env);restored.apply_ipv6(rows)
        self.assertEqual(restored.get(self.mac).alias,'Sensor IPv6')
        self.assertTrue(restored.get(self.mac).trusted)
        self.assertEqual(restored.get(self.mac).first_seen,first)

    def test_unnamed_private_device_keeps_its_name_across_dhcp_and_restart(self):
        mac='6e:63:b9:22:2d:5c'
        device=self.observe(mac=mac)
        self.assertEqual(device.name,'Dispositivo 22:2d:5c')
        self.observe(mac=mac,ip='192.168.1.99')
        self.assertEqual(device.name,'Dispositivo 22:2d:5c')
        restored=State();restored.set_env(self.state.env);restored.load_known()
        self.assertEqual(restored.get(mac).name,device.name)

    def test_stale_identity_cannot_follow_recycled_ip(self):
        old = self.observe()
        stale = time.time()
        other_mac = "00:11:22:33:44:30"
        fresh = self.observe(mac=other_mac)
        self.state.apply_identity({self.ip: {"signals": [{"source": "mDNS", "name": "Old iPhone",
            "observed_at": stale, "expires_at": stale + 120}]}})
        self.assertIsNone(fresh.hostname)
        self.assertFalse(old.online)
        self.assertFalse(old.address_current)

    def test_recycled_ip_invalidates_previous_owners_cached_dns(self):
        self.observe()
        with mock.patch.object(scanner, "_resolver_cache", {self.ip: (time.monotonic() + 600, "old-phone")}):
            self.observe(mac="00:11:22:33:44:30")
            self.assertNotIn(self.ip, scanner._resolver_cache)

    def test_live_multicast_can_confirm_device_that_blocks_icmp(self):
        d = self.observe(False)
        now = time.time()
        self.state.apply_identity({self.ip: {"signals": [{"source": "SSDP", "name": "Living room TV",
            "observed_at": now, "expires_at": now + 120}]}})
        self.assertTrue(d.online)
        self.assertEqual(d.hostname, "Living room TV")

    def test_partial_identity_is_visible_without_inventing_a_mac_then_expires(self):
        now = time.time()
        self.state.apply_identity({self.ip: {"signals": [{"source": "SSDP", "name": "Smart TV",
            "observed_at": now, "expires_at": now + 120}]}})
        partial = self.state.snapshot()["unresolved_devices"]
        self.assertEqual(partial[0]["name"], "Smart TV")
        self.assertNotIn("mac", partial[0])
        self.assertEqual(self.state.devices, {})
        with mock.patch("backend.state.time.time", return_value=now + 121):
            self.assertEqual(self.state.snapshot()["unresolved_devices"], [])
        self.observe(False)
        self.assertEqual(self.state.snapshot()["unresolved_devices"], [])

    def test_old_cache_cannot_move_live_device_or_replace_live_ip_owner(self):
        d = self.observe()
        self.observe(False, ip="192.168.1.90")
        self.assertEqual(d.ip, self.ip)
        other_mac = "00:11:22:33:44:30"
        self.state.update_from_scan([
            scanner.Seen(self.ip, self.mac, confirmed=True),
            scanner.Seen(self.ip, other_mac, confirmed=False),
        ])
        self.assertTrue(d.online)
        self.assertIsNone(self.state.get(other_mac))

    def test_manual_scan_records_new_devices_once(self):
        seen = [scanner.Seen(self.ip, self.mac)]
        with mock.patch.object(main, "STATE", self.state):
            main._apply_scan(seen)
            main._apply_scan(seen)
        events = [e for e in db.recent_events() if e["type"] == "nuevo" and e["mac"] == self.mac]
        self.assertEqual(len(events), 1)

    def test_wake_packet_targets_only_local_broadcast(self):
        self.observe(False)
        sock = mock.MagicMock()
        with mock.patch.object(main, "STATE", self.state), \
             mock.patch.object(main.socket, "socket", return_value=sock):
            result = main.api_wake(self.mac)
        self.assertTrue(result["ok"])
        packet, target = sock.__enter__.return_value.sendto.call_args.args
        self.assertEqual(len(packet), 102)
        self.assertEqual(packet[:6], b"\xff" * 6)
        self.assertEqual(packet[6:], bytes.fromhex(self.mac.replace(":", "")) * 16)
        self.assertEqual(target, ("192.168.1.255", 9))

    def test_offline_device_cannot_be_controlled(self):
        self.observe(False)
        with mock.patch.object(main, "STATE", self.state):
            with self.assertRaises(HTTPException) as error:
                main._device_or_404(self.mac)
        self.assertEqual(error.exception.status_code, 409)

    def test_ports_for_previous_ip_are_not_attached_to_new_ip(self):
        d = self.observe()
        def change_ip(ip):
            d.ip = "192.168.1.90"
            return [{"port": 23, "service": "Telnet"}]
        with mock.patch.object(main, "STATE", self.state), \
             mock.patch.object(main, "_scan_ports", side_effect=change_ip):
            with self.assertRaises(HTTPException) as error:
                main.api_scanports(self.mac)
        self.assertEqual(error.exception.status_code, 409)
        self.assertEqual(d.open_ports, [])


class EvidenceTests(unittest.TestCase):
    def test_ssdp_xml_namespaces_entities_and_redirect_blocking_before_request(self):
        visited = []
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass
            def do_GET(self):
                visited.append(self.path)
                if self.path == "/redirect":
                    self.send_response(302)
                    self.send_header("Location", f"http://localhost:{self.server.server_port}/private")
                    self.end_headers()
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'<root xmlns="urn:schemas-upnp-org:device-1-0"><device>'
                                 b'<friendlyName>TV &amp; audio</friendlyName><modelName>Model 1</modelName>'
                                 b'</device></root>')
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            base = f"http://127.0.0.1:{server.server_port}"
            result = discover.fetch_device_xml(base + "/device", expected_ip="127.0.0.1")
            self.assertEqual(result, {"name": "TV & audio", "model": "Model 1"})
            self.assertEqual(discover.fetch_device_xml(base + "/redirect", expected_ip="127.0.0.1"), {})
            self.assertEqual(visited, ["/device", "/redirect"])
        finally:
            server.shutdown()
            server.server_close()
            worker.join(timeout=2)

    def test_vendor_alone_does_not_imply_device_type(self):
        for vendor in ("Apple", "Amazon", "Samsung", "HP"):
            self.assertEqual(classify(Device(mac="00", vendor=vendor))["type"], "generic")
        self.assertEqual(classify(Device(mac="00", services=["_googlecast._tcp"]))["type"], "generic")

    def test_private_mac_does_not_inherit_vendor_from_prefix(self):
        with mock.patch.object(oui, "_loaded", True), \
             mock.patch.object(oui, "_table", {"021122": "Apple"}):
            self.assertEqual(oui.lookup("02:11:22:33:44:55"), "MAC privada")

    def test_arp_filters_interface_zero_and_multicast_but_keeps_valid_dot255(self):
        output = "\n".join([
            "? (192.168.0.255) at 0:11:22:33:44:55 on en0 ifscope [ethernet]",
            "? (192.168.0.22) at 0:11:22:33:44:66 on en1 ifscope [ethernet]",
            "? (192.168.0.23) at 00:00:00:00:00:00 on en0 ifscope [ethernet]",
            "? (192.168.0.24) at 33:33:00:00:00:01 on en0 ifscope [ethernet]",
        ])
        with mock.patch.object(scanner, "read_neighbors", return_value=None), \
             mock.patch.object(scanner.subprocess, "run", return_value=SimpleNamespace(stdout=output)):
            seen = scanner.read_arp_table("192.168.0.0/23", "en0")
        self.assertEqual([s.ip for s in seen], ["192.168.0.255"])
        self.assertFalse(seen[0].confirmed)

    def test_mdns_expiry_removal_and_address_change(self):
        now = time.time()
        info = SimpleNamespace(properties={b"fn": b"Kitchen", b"md": b"Nest Audio"}, host_ttl=120,
                               parsed_addresses=lambda: ["192.168.1.20"])
        zc = SimpleNamespace(get_service_info=lambda *args, **kwargs: info)
        listener = discover._MdnsListener()
        with mock.patch.object(discover, "_zc_found", {}):
            listener.add_service(zc, "_googlecast._tcp.local.", "kitchen")
            self.assertIn("192.168.1.20", discover._mdns_snapshot())
            info.parsed_addresses = lambda: ["192.168.1.30"]
            listener.update_service(zc, "_googlecast._tcp.local.", "kitchen")
            self.assertNotIn("192.168.1.20", discover._mdns_snapshot())
            listener.remove_service(zc, "_googlecast._tcp.local.", "kitchen")
            self.assertEqual(discover._mdns_snapshot(), {})
            listener.add_service(zc, "_googlecast._tcp.local.", "kitchen")
            with mock.patch.object(discover.time, "time", return_value=now + 130):
                self.assertEqual(discover._mdns_snapshot(), {})

    def test_diagnosis_never_calls_missing_data_healthy(self):
        self.assertEqual(diagnose({})["level"], "unknown")
        result = diagnose({"net_samples": 4, "gw_samples": 4, "rtt_gw": 2, "rtt_net": None, "loss": 100})
        self.assertEqual(result["level"], "warn")
        self.assertIn("no permite atribuirlo al ISP", result["detail"])


if __name__ == "__main__":
    unittest.main()

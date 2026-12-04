import struct
import socket
import unittest
from fastapi import HTTPException
from types import SimpleNamespace
from unittest import mock

from backend import control, lab, main, meter, neighbors, scanner, wake, netinfo
from backend.guard import GatewayGuard
from backend.state import Device, State


class NativeNeighborsTests(unittest.TestCase):
    def test_interface_mac_comes_from_native_data_even_if_ifconfig_is_redacted(self):
        rows = [SimpleNamespace(family=socket.AF_INET, address="192.168.0.13", netmask="255.255.254.0"),
                SimpleNamespace(family=netinfo.psutil.AF_LINK, address="52:39:1f:14:41:eb")]
        with mock.patch.object(netinfo.psutil, "net_if_addrs", return_value={"en0": rows}), \
             mock.patch.object(netinfo, "_run") as shell:
            self.assertEqual(netinfo.get_iface_info("en0"), ("192.168.0.13", "52:39:1f:14:41:eb", "255.255.254.0"))
        shell.assert_not_called()

    def test_native_dotted_netmask_keeps_real_subnet(self):
        self.assertEqual(netinfo._hexmask_to_cidr("192.168.1.20", "255.255.254.0"), "192.168.0.0/23")
    def route(self, mac=b"\x00\x11\x22\x33\x44\x55"):
        dst = bytes([16, 2, 0, 0]) + socket.inet_aton("192.168.0.12") + bytes(8)
        link = bytes([20, 18, 4, 0, 6, 0, len(mac), 0]) + mac
        link = link.ljust(20, b"\0")
        header = bytearray(neighbors.HEADER_SIZE)
        struct.pack_into("=HBBH", header, 0, len(header) + len(dst) + len(link), 5, 4, 4)
        struct.pack_into("=II", header, 8, 0x400, 3)
        return bytes(header) + dst + link

    def test_route_parser_handles_incomplete_and_truncated_records(self):
        self.assertEqual(neighbors.parse_routes(self.route()), [("192.168.0.12", "00:11:22:33:44:55", 4)])
        self.assertEqual(neighbors.parse_routes(self.route(b"")), [])
        self.assertEqual(neighbors.parse_routes(self.route()[:-1]), [])
        self.assertEqual(neighbors.parse_routes(bytes(100)), [])

    def test_native_reader_filters_interfaces_and_never_proves_presence(self):
        rows = [("192.168.0.12", "00:11:22:33:44:55", "en0"),
                ("192.168.0.13", "00:11:22:33:44:66", "en1"),
                ("192.168.0.255", "ff:ff:ff:ff:ff:ff", "en0")]
        with mock.patch.object(scanner, "read_neighbors", return_value=rows):
            seen = scanner.read_arp_table("192.168.0.0/24", "en0")
        self.assertEqual(len(seen), 1)
        self.assertFalse(seen[0].confirmed)


class LabControllerTests(unittest.TestCase):
    def setUp(self):
        self.ctl = control.Controller(SimpleNamespace(iface="en0", mac="00:11:22:33:44:10", gateway_ip="192.168.0.1"))
        self.mac, self.ip = "00:11:22:33:44:20", "192.168.0.12"
        for method, value in (("ensure_gw_mac", "00:11:22:33:44:01"), ("_enable_forwarding", True),
                              ("_disable_forwarding", None), ("_configure_pipe", True),
                              ("_apply_pf", True), ("_send_poison", True), ("_send_heal", None),
                              ("_delete_pipes", None), ("_teardown_pf", None), ("start", None)):
            patch = mock.patch.object(self.ctl, method, return_value=value)
            patch.start(); self.addCleanup(patch.stop)

    def test_profiles_match_real_shaping_options_and_do_not_start_arp_before_pf(self):
        d = Device(self.mac, self.ip)
        for profile, config in lab.PROFILES.items():
            result = lab.apply_profile(self.ctl, d, profile, 10)
            self.assertTrue(result["ok"])
            self.assertIsNotNone(self.ctl.victims[self.mac]["deadline"])
            if not config.get("kick"):
                self.assertEqual(self.ctl._configure_pipe.call_args.args[1:],
                                 (config["kbps"], config.get("delay_ms", 0), config.get("loss_pct", 0)))
            self.ctl.restore(self.mac)

    def test_failed_pf_rolls_back_without_poisoning_or_leaving_a_pipe(self):
        self.ctl._apply_pf.return_value = False
        self.assertFalse(self.ctl.limit(self.ip, self.mac, 56)["ok"])
        self.ctl._send_poison.assert_not_called()
        self.assertEqual(self.ctl.victims, {})
        self.assertEqual(self.ctl._pipe_for, {})
        self.ctl._disable_forwarding.assert_called()

    def test_failed_arp_is_reported_and_releases_forwarding(self):
        self.ctl._send_poison.return_value = False
        self.assertFalse(self.ctl.limit(self.ip, self.mac, 56)["ok"])
        self.assertEqual(self.ctl.victims, {})
        self.ctl._delete_pipes.assert_called()

    def test_expiry_restores_even_if_wall_clock_changes(self):
        with mock.patch.object(control.time, "monotonic", return_value=100):
            self.ctl.kick(self.ip, self.mac, expires_in=10)
        with mock.patch.object(control.time, "monotonic", return_value=111), \
             mock.patch.object(control.time, "time", return_value=0):
            self.assertEqual(self.ctl.expire_targets(), [self.mac])
        self.assertEqual(self.ctl.victims, {})
        self.ctl._send_heal.assert_called_once_with(self.ip, self.mac)

    def test_pipe_numbers_are_reused_after_more_than_one_hundred_sessions(self):
        for _ in range(150):
            self.assertTrue(self.ctl.limit(self.ip, self.mac, 1000)["ok"])
            self.ctl.restore(self.mac)
        self.assertEqual(self.ctl._pipe_for, {})

    def test_expiring_a_lab_profile_preserves_other_controls(self):
        other = "00:11:22:33:44:30"
        self.ctl.limit("192.168.0.30", other, 1000)
        self.ctl.kick(self.ip, self.mac, expires_in=10)
        self.ctl.victims[self.mac]["deadline"] = 1
        self.ctl.expire_targets()
        self.assertIn(other, self.ctl.victims)
        self.ctl._disable_forwarding.assert_not_called()

    def test_non_finite_loss_is_rejected(self):
        self.assertFalse(self.ctl.limit(self.ip, self.mac, 0, loss_pct=float("nan"))["ok"])
        self.ctl._send_poison.assert_not_called()

    def test_arp_filtered_device_uses_observed_icmp_neighbor(self):
        self.ctl.env.ip = "192.168.0.13"
        with mock.patch.object(self.ctl, "_scapy") as scapy, \
             mock.patch.object(scanner, "probe_neighbor", return_value=self.mac) as probe:
            scapy.return_value = (mock.MagicMock(), mock.MagicMock(), mock.Mock(), mock.Mock(return_value=([], [])))
            self.assertEqual(self.ctl.resolve_mac(self.ip), self.mac)
        probe.assert_called_once_with(self.ip, "en0", "192.168.0.13")

    def test_reaper_clears_expired_lab_and_leaves_manual_limits(self):
        state = State()
        d = Device(self.mac, self.ip, managed=True, action="lab", lab_profile="lag", expires_at=10)
        other = Device("other", "192.168.0.30", managed=True, action="limit")
        state.devices = {d.mac: d, other.mac: other}
        with mock.patch.object(main, "STATE", state), mock.patch.object(main, "CTL", self.ctl), \
             mock.patch.object(main, "METER", None), mock.patch.object(main.db, "record_event"):
            main._reap_expired(20)
        self.assertEqual(d.action, "none")
        self.assertIsNone(d.lab_profile)
        self.assertEqual(other.action, "limit")

    def test_api_refuses_lab_without_root_before_changing_controller(self):
        with mock.patch.object(main.os, "geteuid", return_value=501), \
             mock.patch.object(main, "CTL", self.ctl):
            with self.assertRaises(HTTPException) as failure:
                main.api_lab(self.mac, "pause", 10)
        self.assertEqual(failure.exception.status_code, 403)
        self.ctl._send_poison.assert_not_called()

    def test_api_rejects_unbounded_duration_before_changing_controller(self):
        with mock.patch.object(main, "_require_root"), mock.patch.object(main, "_require_no_audit"), \
             mock.patch.object(main, "_device_or_404", return_value=Device(self.mac, self.ip)), \
             mock.patch.object(main, "CTL", self.ctl):
            with self.assertRaises(HTTPException) as failure:
                main.api_lab(self.mac, "pause", 999)
        self.assertEqual(failure.exception.status_code, 422)
        self.ctl._send_poison.assert_not_called()

    def test_capture_start_failure_restores_target_and_reports_failure(self):
        d = Device(self.mac, self.ip)
        ctl = mock.Mock(); ctl.watch.return_value = {"ok": True}
        usage = mock.Mock(); usage.add.return_value = False
        with mock.patch.object(main, "_require_root"), \
             mock.patch.object(main, "_device_or_404", return_value=d), \
             mock.patch.object(main, "CTL", ctl), mock.patch.object(main, "METER", usage):
            with self.assertRaises(HTTPException) as failure:
                main.api_watch(self.mac)
        self.assertEqual(failure.exception.status_code, 409)
        self.assertEqual(d.action, "none")
        self.assertFalse(d.managed)
        ctl.restore.assert_called_once_with(self.mac)


class FlowTests(unittest.TestCase):
    def test_wol_magic_packet_travels_over_real_udp_socket(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
            receiver.bind(("127.0.0.1", 0))
            receiver.settimeout(1)
            wake.send("00:11:22:33:44:55", "127.0.0.1", "127.0.0.1", receiver.getsockname()[1])
            packet = receiver.recv(1024)
        self.assertEqual(packet, b"\xff" * 6 + bytes.fromhex("001122334455") * 16)

    def test_forwarded_packets_are_counted_once_and_payload_is_not_stored(self):
        from scapy.layers.inet import IP, TCP
        from scapy.layers.l2 import Ether
        local, remote_mac = "00:11:22:33:44:10", "00:11:22:33:44:20"
        m = meter.Meter("en0", local)
        m.active.add("192.168.0.12")
        packet = Ether(src=remote_mac, dst=local)/IP(src="192.168.0.12", dst="1.1.1.1")/TCP(sport=51000, dport=443)/b"private payload"
        m._on_pkt(packet)
        forwarded = packet.copy(); forwarded[Ether].src = local
        m._on_pkt(forwarded)
        flows = m.snapshot_flows("192.168.0.12")
        self.assertEqual(len(flows), 1)
        self.assertEqual(flows[0]["bytes"], len(packet))
        self.assertEqual(flows[0]["remote_ip"], "1.1.1.1")
        self.assertNotIn("private payload", repr(flows))
        self.assertEqual(m.snapshot()["192.168.0.12"]["tx_total"], len(packet))
        m.retarget("192.168.0.12", "192.168.0.22")
        self.assertEqual(len(m.snapshot_flows("192.168.0.22")), 1)
        m.remove("192.168.0.22")
        self.assertEqual(m.snapshot_flows("192.168.0.22"), [])

    def test_flow_table_is_bounded_and_expires(self):
        from scapy.layers.inet import IP, UDP
        m = meter.Meter("en0")
        m.active.add("192.168.0.12")
        for port in range(200):
            m._on_pkt(IP(src="192.168.0.12", dst="1.1.1.1")/UDP(sport=30000, dport=port))
        self.assertLessEqual(len(m._flows["192.168.0.12"]), 128)
        with mock.patch.object(meter.time, "time", return_value=99999999999):
            self.assertEqual(m.snapshot_flows("192.168.0.12"), [])


class GuardTests(unittest.TestCase):
    def test_gateway_changes_are_deduplicated_and_recovery_clears_alert(self):
        guard = GatewayGuard()
        self.assertFalse(guard.observe("192.168.0.1", "first"))
        self.assertTrue(guard.observe("192.168.0.1", "second"))
        self.assertFalse(guard.observe("192.168.0.1", "second"))
        self.assertTrue(guard.snapshot()["alert"])
        guard.observe("192.168.0.1", "first")
        self.assertFalse(guard.snapshot()["alert"])
        guard.observe("192.168.0.1", "second"); guard.accept()
        self.assertEqual(guard.snapshot()["baseline"], "second")
        self.assertFalse(guard.snapshot()["alert"])

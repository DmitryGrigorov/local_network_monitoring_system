"""LAN inventory: MAC/address helpers, the ARP and adapter parsers, network identity, the scan.
No ping, no ARP read, no socket: subprocess and the helpers that touch the OS are replaced.
python -m unittest discover -s tests"""
import ipaddress
import os
import sys
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from backend import lan  # noqa: E402

ME, GW = "192.168.50.20", "192.168.50.1"
GW_MAC = "02:00:00:00:00:fe"
NET = ipaddress.ip_network("192.168.50.0/24")

IPCONFIG = ("Windows IP Configuration\r\n\r\n"
            "Ethernet adapter Ethernet:\r\n"
            "   Physical Address. . . . . . . . . : 02-00-00-00-00-AA\r\n"
            "   IPv4 Address. . . . . . . . . . . : 10.99.0.7(Preferred)\r\n\r\n"
            "Wireless LAN adapter Wi-Fi:\r\n"
            "   Physical Address. . . . . . . . . : 02-00-00-00-00-BB\r\n"
            "   IPv4 Address. . . . . . . . . . . : 192.168.50.20(Preferred)\r\n")
IFCONFIG = ("lo0: flags=8049<UP,LOOPBACK>\n\tinet 127.0.0.1 netmask 0xff000000\n"
            "en0: flags=8863<UP,BROADCAST>\n\tether 02:00:00:00:00:cc\n\tinet 192.168.50.20 netmask 0xffffff00 broadcast 192.168.50.255\n"
            "en1: flags=8863<UP,BROADCAST>\n\tether 02:00:00:00:00:dd\n\tinet 10.99.0.7 netmask 0xffffff00\n")


def proc(stdout=b"", returncode=0):
    return types.SimpleNamespace(stdout=stdout, returncode=returncode)


class MacHelpersTest(unittest.TestCase):
    def test_norm_mac(self):
        self.assertEqual(lan.norm_mac("02-00-00-00-00-AB"), "02:00:00:00:00:ab")
        self.assertEqual(lan.norm_mac("2:0:0:0:0:b"), "02:00:00:00:00:0b")
        self.assertEqual(lan.norm_mac("02:00:00:00:00:01"), "02:00:00:00:00:01")

    def test_mac_pattern_does_not_bite_into_longer_hex_runs(self):
        self.assertIsNone(lan._MAC_RE.search("fe80::200:ff:fe00:1:2:3:4"))
        self.assertEqual(lan._MAC_RE.search("at 2:0:0:0:0:1 on en0").group(1), "2:0:0:0:0:1")

    def test_random_mac_is_the_locally_administered_bit(self):
        self.assertTrue(lan.random_mac("02:00:00:00:00:01"))
        self.assertTrue(lan.random_mac("fe:00:00:00:00:01"))
        self.assertFalse(lan.random_mac("00:00:00:00:00:01"))
        self.assertFalse(lan.random_mac("fc:00:00:00:00:01"))

    def test_random_mac_of_nothing(self):
        for bad in (None, "", "zz:00", 5):
            self.assertFalse(lan.random_mac(bad), bad)


class AddressGuardsTest(unittest.TestCase):
    def test_usable(self):
        self.assertTrue(lan._usable("192.168.50.7", NET))
        for bad in ("192.168.50.0", "192.168.50.255", "192.168.51.7", "224.0.0.251", "0.0.0.0", "not-an-ip", ""):
            self.assertFalse(lan._usable(bad, NET), bad)

    def test_own_network_is_the_private_slash_24(self):
        with mock.patch.object(lan, "_local_ip", return_value=ME):
            self.assertEqual(lan.own_network(), NET)
        with mock.patch.object(lan, "_local_ip", return_value=None):
            self.assertIsNone(lan.own_network())

    def test_in_own_network(self):
        with mock.patch.object(lan, "_local_ip", return_value=ME):
            self.assertTrue(lan.in_own_network("192.168.50.7"))
            for bad in ("192.168.50.0", "192.168.50.255", "10.99.0.7", "example.com", "", "192.168.50.7; reboot"):
                self.assertFalse(lan.in_own_network(bad), bad)
        with mock.patch.object(lan, "_local_ip", return_value=None):
            self.assertFalse(lan.in_own_network("192.168.50.7"))


class OsReadersTest(unittest.TestCase):
    def test_local_ip_from_the_socket_and_none_on_failure(self):
        s = mock.Mock()
        s.getsockname.return_value = (ME, 5000)
        with mock.patch.object(lan.socket, "socket", return_value=s):
            self.assertEqual(lan._local_ip(), ME)
        s.close.assert_called_once()
        s.connect.side_effect = OSError("no route")
        with mock.patch.object(lan.socket, "socket", return_value=s):
            self.assertIsNone(lan._local_ip())
        self.assertEqual(s.close.call_count, 2)

    def test_ping(self):
        with mock.patch.object(lan.subprocess, "run", return_value=proc(returncode=0)) as run:
            self.assertEqual(lan._ping(GW), GW)
            self.assertEqual(run.call_args[0][0][0], "ping")
            self.assertEqual(run.call_args[0][0][-1], GW)
        with mock.patch.object(lan.subprocess, "run", return_value=proc(returncode=1)):
            self.assertIsNone(lan._ping(GW))
        with mock.patch.object(lan.subprocess, "run", side_effect=OSError("no ping")):
            self.assertIsNone(lan._ping(GW))

    def test_ping_flags_per_system(self):
        for win, mac, flag in ((True, False, "-n"), (False, True, "-t"), (False, False, "-W")):
            with mock.patch.object(lan, "_IS_WIN", win), mock.patch.object(lan, "_IS_MAC", mac), \
                    mock.patch.object(lan.subprocess, "run", return_value=proc()) as run:
                lan._ping(GW)
            self.assertIn(flag, run.call_args[0][0])

    def test_arp_table_unreadable(self):
        with mock.patch.object(lan.subprocess, "run", side_effect=OSError("no arp")):
            self.assertEqual(lan._arp_table(), {})

    def test_arp_table_drops_broadcast_and_empty_entries(self):
        out = ("  192.168.50.1     02-00-00-00-00-fe   dynamic\n"
               "  192.168.50.255   ff-ff-ff-ff-ff-ff   static\n"
               "  192.168.50.9     00-00-00-00-00-00   invalid\n"
               "  no address here\n")
        with mock.patch.object(lan.subprocess, "run", return_value=proc(out)):
            self.assertEqual(lan._arp_table(), {GW: GW_MAC})

    def test_own_mac_windows_picks_the_adapter_that_holds_the_address(self):
        with mock.patch.object(lan, "_IS_WIN", True), \
                mock.patch.object(lan.subprocess, "run", return_value=proc(IPCONFIG.encode("cp866"))):
            self.assertEqual(lan._own_mac(ME), "02:00:00:00:00:bb")
            self.assertEqual(lan._own_mac("10.99.0.7"), "02:00:00:00:00:aa")
            self.assertIsNone(lan._own_mac("192.168.50.99"))

    def test_own_mac_macos(self):
        with mock.patch.object(lan, "_IS_WIN", False), mock.patch.object(lan, "_IS_MAC", True), \
                mock.patch.object(lan.subprocess, "run", return_value=proc(IFCONFIG.encode())):
            self.assertEqual(lan._own_mac(ME), "02:00:00:00:00:cc")
            self.assertIsNone(lan._own_mac("192.168.50.2"))                # must not match 192.168.50.20

    def test_own_mac_other_systems_use_the_node_id(self):
        with mock.patch.object(lan, "_IS_WIN", False), mock.patch.object(lan, "_IS_MAC", False), \
                mock.patch("uuid.getnode", return_value=0x0200000000EE):
            self.assertEqual(lan._own_mac(ME), "02:00:00:00:00:ee")

    def test_own_mac_never_raises(self):
        with mock.patch.object(lan, "_IS_WIN", True), mock.patch.object(lan.subprocess, "run", side_effect=OSError()):
            self.assertIsNone(lan._own_mac(ME))

    def test_hostname(self):
        with mock.patch.object(lan.socket, "gethostbyaddr", return_value=("phone-a.lan", [], [ME])):
            self.assertEqual(lan._hostname(ME), "phone-a.lan")
        with mock.patch.object(lan.socket, "gethostbyaddr", side_effect=OSError()):
            self.assertIsNone(lan._hostname(ME))

    def test_gateway_ip_reads_the_route_table(self):
        out = b"          0.0.0.0          0.0.0.0      192.168.50.1    192.168.50.20     35\r\n"
        with mock.patch.object(lan.subprocess, "run", return_value=proc(out)):
            self.assertEqual(lan._gateway_ip(), GW)
        with mock.patch.object(lan.subprocess, "run", side_effect=OSError()):
            self.assertIsNone(lan._gateway_ip())

    def test_parse_gateway_ignores_non_default_routes(self):
        out = ("     192.168.50.0    255.255.255.0         On-link     192.168.50.20    291\n"
               "          0.0.0.0          0.0.0.0         On-link     192.168.50.20     35\n")
        self.assertIsNone(lan.parse_gateway(out))
        self.assertIsNone(lan.parse_gateway(""))


class CurrentNetworkTest(unittest.TestCase):
    def setUp(self):
        self.pc = mock.patch.dict(lan._net_cache, {"ts": 0.0, "ip": None, "value": None})
        self.pc.start()

    def tearDown(self):
        self.pc.stop()

    def patched(self, ip=ME, gw=GW, arp=None, ping=None):
        arp = [{GW: GW_MAC}] if arp is None else arp
        return (mock.patch.object(lan, "_local_ip", return_value=ip), mock.patch.object(lan, "_gateway_ip", return_value=gw),
                mock.patch.object(lan, "_arp_table", side_effect=arp + arp[-1:] * 5),
                mock.patch.object(lan, "_ping", return_value=ping))

    def test_identity_is_the_router_mac(self):
        a, b, c, d = self.patched()
        with a, b, c, d:
            self.assertEqual(lan.current_network(), {"id": "gw:" + GW_MAC, "cidr": "192.168.50.0/24",
                                                     "gateway": GW, "gateway_mac": GW_MAC})

    def test_router_missing_from_arp_is_pinged_and_read_again(self):
        a, b, c, d = self.patched(arp=[{}, {GW: GW_MAC}])
        with a, b, c, d as ping:
            self.assertEqual(lan.current_network()["id"], "gw:" + GW_MAC)
            ping.assert_called_once_with(GW)

    def test_without_the_router_mac_the_subnet_is_the_identity(self):
        a, b, c, d = self.patched(arp=[{}])
        with a, b, c, d:
            n = lan.current_network()
        self.assertEqual((n["id"], n["gateway"], n["gateway_mac"]), ("net:192.168.50.0/24", GW, None))

    def test_no_gateway_at_all(self):
        a, b, c, d = self.patched(gw=None)
        with a, b, c as arp, d:
            n = lan.current_network()
            arp.assert_not_called()
        self.assertEqual((n["id"], n["gateway"]), ("net:192.168.50.0/24", None))

    def test_offline_or_public_address_is_no_network(self):
        for ip in (None, "8.8.8.8"):
            a, b, c, d = self.patched(ip=ip)
            with a, b, c, d:
                self.assertIsNone(lan.current_network(), ip)

    def test_answer_is_cached_until_it_ages_or_the_address_changes(self):
        a, b, c, d = self.patched()
        with a, b as gw, c, d:
            first = lan.current_network()
            self.assertIs(lan.current_network(), first)
            self.assertEqual(gw.call_count, 1)
            lan.current_network(max_age=0)
            self.assertEqual(gw.call_count, 2)
        a, b, c, d = self.patched(ip="192.168.50.77")
        with a, b as gw, c, d:
            lan.current_network()
            self.assertEqual(gw.call_count, 1)


class ScanTest(unittest.TestCase):
    def scan(self, alive, arp, names=None, own_mac="02:00:00:00:00:bb", ip=ME):
        names = names or {}
        with mock.patch.object(lan, "_local_ip", return_value=ip), \
                mock.patch.object(lan, "_ping", side_effect=lambda a: a if a in alive else None) as ping, \
                mock.patch.object(lan, "_arp_table", return_value=arp), \
                mock.patch.object(lan, "_hostname", side_effect=lambda a: names.get(a)), \
                mock.patch.object(lan, "_own_mac", return_value=own_mac), \
                mock.patch.object(lan.socket, "setdefaulttimeout"):
            hosts, note = lan.scan(max_workers=8)
        self.pinged = [c.args[0] for c in ping.call_args_list]
        return hosts, note

    def test_no_address_no_scan(self):
        hosts, note = self.scan([], {}, ip=None)
        self.assertEqual(hosts, [])
        self.assertIsNotNone(note)
        self.assertEqual(self.pinged, [])

    def test_only_the_own_subnet_is_pinged(self):
        self.scan([], {})
        self.assertEqual(len(self.pinged), 254)
        self.assertTrue(all(p.startswith("192.168.50.") for p in self.pinged))
        self.assertNotIn("192.168.50.0", self.pinged)
        self.assertNotIn("192.168.50.255", self.pinged)

    def test_hosts_are_sorted_by_address_not_by_text(self):
        alive = ["192.168.50.100", "192.168.50.9", GW]
        hosts, note = self.scan(alive, {GW: GW_MAC, "192.168.50.9": "00:00:5e:00:53:09"})
        self.assertIsNone(note)
        self.assertEqual([h["ip"] for h in hosts], [GW, "192.168.50.9", ME, "192.168.50.100"])
        by = {h["ip"]: h for h in hosts}
        self.assertEqual((by[GW]["mac"], by[GW]["random_mac"]), (GW_MAC, True))
        self.assertEqual((by["192.168.50.9"]["mac"], by["192.168.50.9"]["random_mac"]), ("00:00:5e:00:53:09", False))
        self.assertEqual((by["192.168.50.100"]["mac"], by["192.168.50.100"]["random_mac"]), (None, False))

    def test_this_pc_is_listed_with_its_adapter_mac_even_if_it_ignores_ping(self):
        hosts, _note = self.scan([], {})
        self.assertEqual(hosts, [{"ip": ME, "mac": "02:00:00:00:00:bb", "hostname": None, "random_mac": True}])

    def test_this_pc_is_not_listed_twice(self):
        hosts, _note = self.scan([ME], {})
        self.assertEqual([h["ip"] for h in hosts], [ME])

    def test_local_suffix_is_cut_from_names(self):
        alive = ["192.168.50.5", "192.168.50.6", "192.168.50.7", "192.168.50.8"]
        names = {"192.168.50.5": "phone-a.lan", "192.168.50.6": "tv-b.local", "192.168.50.7": "pc-c.home",
                 "192.168.50.8": "printer.example.com"}
        hosts, _note = self.scan(alive, {}, names)
        self.assertEqual([h["hostname"] for h in hosts if h["ip"] != ME], ["phone-a", "tv-b", "pc-c", "printer.example.com"])


if __name__ == "__main__":
    unittest.main()

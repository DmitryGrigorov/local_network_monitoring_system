"""Parsers and guards on sample OS output (Windows EN/RU, macOS), runnable on any OS:
python -m unittest discover -s tests"""
import os
import sys
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from backend import wifi, lan, channels, ports  # noqa: E402

NETSH_EN = """
SSID 1 : Home
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : CCMP
    BSSID 1                 : aa:bb:cc:dd:ee:01
         Signal             : 81%
         Radio type         : 802.11ax
         Band               : 5 GHz
         Channel            : 36
    BSSID 2                 : aa:bb:cc:dd:ee:02
         Signal             : 40%
         Channel            : 6
"""
NETSH_RU = """
SSID 1 : Дача
    Тип сети                : Инфраструктура
    Проверка подлинности    : WPA3-Personal
    BSSID 1                 : 11:22:33:44:55:66
         Сигнал             : 55%
         Тип радио          : 802.11ac
         Диапазон           : 2,4 ГГц
         Канал              : 11
"""
NETSH_LOCATION = """Interface name : Wi-Fi 2
Network shell commands need location permission to access WLAN information. Turn on Location services on the
Location page in Privacy & security settings.
start ms-settings:privacy-location
"""
ARP_MAC = """? (10.20.30.1) at a4:b:5c:1:d2:3 on en0 ifscope [ethernet]
? (10.20.30.140) at c8:3a:35:10:20:30 on en0 ifscope [ethernet]
? (10.20.30.77) at (incomplete) on en0 ifscope [ethernet]
? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
"""
ARP_WIN = """Interface: 10.20.30.240 --- 0x9
  Internet Address      Physical Address      Type
  10.20.30.1           a4-0b-5c-01-d2-03     dynamic
  10.20.30.255         ff-ff-ff-ff-ff-ff     static
"""
SP_JSON = {"SPAirPortDataType": [{"spairport_airport_interfaces": [{
    "_name": "en0",
    "spairport_current_network_information": {
        "_name": "Home", "spairport_network_channel": "36 (5GHz, 80MHz)",
        "spairport_security_mode": "spairport_security_mode_wpa2_personal",
        "spairport_signal_noise": "-52 dBm / -93 dBm", "spairport_network_phymode": "802.11ax"},
    "spairport_airport_other_local_wireless_networks": [
        {"_name": "Neighbour", "spairport_network_channel": "6 (2GHz, 20MHz)",
         "spairport_security_mode": "spairport_security_mode_wpa3_transition",
         "spairport_signal_noise": "-71 dBm / -95 dBm"},
        {"_name": "NoSignal", "spairport_network_channel": "1 (2GHz, 20MHz)"},
    ]}]}]}


class Windows(unittest.TestCase):
    def test_netsh_en(self):
        aps = wifi.parse_netsh(NETSH_EN)
        self.assertEqual([(a["bssid"], a["signal"], a["channel"], a["band"]) for a in aps],
                         [("aa:bb:cc:dd:ee:01", 81, 36, "5 GHz"), ("aa:bb:cc:dd:ee:02", 40, 6, "2.4 GHz")])
        self.assertEqual(aps[0]["auth"], "WPA2-Personal")

    def test_netsh_ru_and_cp866(self):
        text = wifi._decode(NETSH_RU.encode("cp866"))
        (ap,) = wifi.parse_netsh(text)
        self.assertEqual((ap["ssid"], ap["signal"], ap["channel"], ap["band"], ap["auth"]),
                         ("Дача", 55, 11, "2.4 GHz", "WPA3-Personal"))

    def test_location_refusal(self):
        self.assertTrue(wifi.needs_location(NETSH_LOCATION))
        self.assertFalse(wifi.needs_location(NETSH_EN))
        with mock.patch.object(wifi, "is_windows", return_value=True), \
                mock.patch.object(wifi, "_run_netsh", return_value=NETSH_LOCATION):
            aps, note = wifi.scan()
        self.assertEqual(aps, [])
        self.assertTrue(wifi.is_location_note(note))

    def test_arp_windows(self):
        with mock.patch.object(lan.subprocess, "run", return_value=types.SimpleNamespace(stdout=ARP_WIN)):
            self.assertEqual(lan._arp_table(), {"10.20.30.1": "a4:0b:5c:01:d2:03"})


class MacOS(unittest.TestCase):
    def test_arp_short_octets(self):
        with mock.patch.object(lan.subprocess, "run", return_value=types.SimpleNamespace(stdout=ARP_MAC)):
            t = lan._arp_table()
        self.assertEqual(t["10.20.30.1"], "a4:0b:5c:01:d2:03")
        self.assertEqual(t["10.20.30.140"], "c8:3a:35:10:20:30")
        self.assertNotIn("10.20.30.77", t)          # (incomplete)

    def test_system_profiler(self):
        aps = wifi.parse_system_profiler(SP_JSON)
        by = {a["ssid"]: a for a in aps}
        self.assertEqual(set(by), {"Home", "Neighbour"})   # без сигнала — пропущена
        self.assertEqual((by["Home"]["channel"], by["Home"]["band"], by["Home"]["signal"]), (36, "5 GHz", 96))
        self.assertEqual((by["Neighbour"]["channel"], by["Neighbour"]["band"]), (6, "2.4 GHz"))
        self.assertTrue(by["Home"]["bssid"].startswith("02:"))
        again = {a["ssid"]: a["bssid"] for a in wifi.parse_system_profiler(SP_JSON)}
        self.assertEqual(again["Home"], by["Home"]["bssid"])      # одинаковый id между сканами — история не рвётся

    def _fake_corewlan(self, nets):
        class Ch:
            def __init__(self, n, b): self.n, self.b = n, b
            def channelNumber(self): return self.n
            def channelBand(self): return self.b

        class Net:
            def __init__(self, ssid, bssid, rssi, ch, band):
                self._s, self._b, self._r, self._c = ssid, bssid, rssi, Ch(ch, band)
            def ssid(self): return self._s
            def bssid(self): return self._b
            def rssiValue(self): return self._r
            def wlanChannel(self): return self._c

        iface = types.SimpleNamespace(scanForNetworksWithName_error_=lambda *_: ([Net(*n) for n in nets], None))
        client = types.SimpleNamespace(interface=lambda: iface)
        return types.SimpleNamespace(CWWiFiClient=types.SimpleNamespace(sharedWiFiClient=lambda: client))

    def test_corewlan(self):
        fake = self._fake_corewlan([("Home", "AA:BB:CC:DD:EE:FF", -50, 149, 2), ("Next", "11:22:33:44:55:66", -80, 1, 1)])
        with mock.patch.dict(sys.modules, {"CoreWLAN": fake}):
            aps, note = wifi._scan_corewlan()
        self.assertIsNone(note)
        self.assertEqual([(a["bssid"], a["signal"], a["band"]) for a in aps],
                         [("aa:bb:cc:dd:ee:ff", 100, "5 GHz"), ("11:22:33:44:55:66", 40, "2.4 GHz")])

    def test_corewlan_without_location(self):
        fake = self._fake_corewlan([(None, None, -60, 6, 1), (None, None, -70, 36, 2)])
        with mock.patch.dict(sys.modules, {"CoreWLAN": fake}):
            aps, note = wifi._scan_corewlan()
        self.assertEqual(aps, [])
        self.assertEqual(note, wifi.MAC_LOCATION_NOTE)
        self.assertTrue(wifi.is_location_note(note))

    def test_rssi(self):
        self.assertEqual([wifi.rssi_to_pct(x) for x in (-100, -75, -50, -30, None)], [0, 50, 100, 100, None])


class Guards(unittest.TestCase):
    def test_port_check_refuses_foreign_ip(self):
        with mock.patch.object(lan, "_local_ip", return_value="10.20.30.240"):
            for ip in ("8.8.8.8", "10.20.31.5", "10.20.30.255", "10.20.30.0"):
                with self.assertRaises(ValueError):
                    ports.check(ip)
            self.assertTrue(lan.in_own_network("10.20.30.5"))

    def test_public_subnet_not_scanned(self):
        with mock.patch.object(lan, "_local_ip", return_value="5.6.7.8"):
            self.assertIsNone(lan.own_network())
            hosts, note = lan.scan()
        self.assertEqual(hosts, [])
        self.assertIn("частная", note)

    def test_random_mac(self):
        self.assertTrue(lan.random_mac("1a:2b:3c:4d:5e:6f"))
        self.assertFalse(lan.random_mac("c8:3a:35:10:20:30"))


class Channels(unittest.TestCase):
    def test_best_channel_ignores_stale(self):
        now = time.time()
        nets = [{"ssid": "A", "channel": 1, "band": "2.4 GHz", "signal": 90, "last_ts": now},
                {"ssid": "B", "channel": 6, "band": "2.4 GHz", "signal": 40, "last_ts": now},
                {"ssid": "old", "channel": 11, "band": "2.4 GHz", "signal": 99, "last_ts": now - 9999}]
        self.assertEqual(channels.analyze(nets)["2.4 GHz"]["best"], 11)


class GatewayParse(unittest.TestCase):
    def test_macos(self):
        self.assertEqual(lan.parse_gateway("   route to: default\n    gateway: 192.168.2.1\n  interface: en0"),
                         "192.168.2.1")

    def test_linux(self):
        self.assertEqual(lan.parse_gateway("default via 10.0.0.1 dev wlan0 proto dhcp"), "10.0.0.1")

    def test_windows(self):
        out = "Network Destination        Netmask          Gateway       Interface  Metric\n" \
              "          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.50     35\n"
        self.assertEqual(lan.parse_gateway(out), "192.168.1.1")

    def test_none(self):
        self.assertIsNone(lan.parse_gateway("nothing here"))


if __name__ == "__main__":
    unittest.main()

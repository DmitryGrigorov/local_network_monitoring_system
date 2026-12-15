"""Passive Wi-Fi survey: the netsh / system_profiler / nmcli parsers and the scan branches on sample
text. The adapter is never asked: subprocess is replaced everywhere.
python -m unittest discover -s tests"""
import json
import os
import subprocess
import sys
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from backend import wifi  # noqa: E402

B1, B2, B3 = "02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:03"

NETSH = f"""
Interface name : Wi-Fi
There are 3 networks currently visible.

SSID 1 : Net-A
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : CCMP
    BSSID 1                 : {B1.upper()}
         Signal             : 81%
         Radio type         : 802.11ax
         Band               : 5 GHz
         Channel            : 44

SSID 2 :
    Network type            : Infrastructure
    Authentication          : Open
    Encryption              : None
    BSSID 1                 : {B2}
         Signal             : 30%
         Radio type         : 802.11n
         Channel            : 11

SSID 3 : Net-C
    Network type            : Infrastructure
    Encryption              : CCMP
    BSSID 1                 : {B3}
         Signal             : 55%
         Channel            : 149
"""

# Windows 11 prints the load of the access point under every BSSID
NETSH_WIN11 = f"""
SSID 1 : Net-A
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : CCMP
    BSSID 1                 : {B1}
         Signal             : 81%
         Radio type         : 802.11ax
         Band               : 5 GHz
         Channel            : 44
         Bss Load:
             Connected Stations:         3
             Channel Utilization:        25 (9 %)
             Medium Available Capacity:  0 (0 us/s)
         Basic rates (Mbps) : 6 12 24
         Other rates (Mbps) : 9 18 36 48 54
"""


def proc(stdout=b""):
    return types.SimpleNamespace(stdout=stdout, returncode=0)


class BandTest(unittest.TestCase):
    def test_band_from_the_label(self):
        self.assertEqual([wifi._band_from(t) for t in ("5 GHz", "6 GHz", "2.4 GHz", " 2,4 ГГц", "5 ГГц", "", "неизвестно")],
                         ["5 GHz", "6 GHz", "2.4 GHz", "2.4 GHz", "5 GHz", None, None])

    def test_band_from_the_channel(self):
        self.assertEqual([wifi._band_from_channel(c) for c in (None, 0, 1, 14, 15, 31, 32, 36, 177, 178)],
                         [None, None, "2.4 GHz", "2.4 GHz", None, None, "5 GHz", "5 GHz", "5 GHz", None])


class DecodeTest(unittest.TestCase):
    def test_utf8_first(self):
        self.assertEqual(wifi._decode("Канал : 11".encode("utf-8")), "Канал : 11")

    def test_console_code_page_when_not_utf8(self):
        self.assertEqual(wifi._decode("Канал : 11".encode("cp866")), "Канал : 11")

    def test_empty(self):
        self.assertEqual(wifi._decode(b""), "")


class ParseNetshTest(unittest.TestCase):
    def test_nothing_to_parse(self):
        self.assertEqual(wifi.parse_netsh(""), [])
        self.assertEqual(wifi.parse_netsh("There are 0 networks currently visible.\n"), [])

    def test_fields(self):
        a, hidden, c = wifi.parse_netsh(NETSH)
        self.assertEqual(a, {"ssid": "Net-A", "bssid": B1, "signal": 81, "channel": 44, "band": "5 GHz",
                             "radio": "802.11ax", "auth": "WPA2-Personal"})
        self.assertEqual((hidden["ssid"], hidden["auth"], hidden["band"], hidden["radio"]), (None, "Open", "2.4 GHz", "802.11n"))
        self.assertEqual((c["channel"], c["band"]), (149, "5 GHz"))               # band worked out from the channel

    def test_security_of_one_network_does_not_leak_into_the_next(self):
        self.assertIsNone(wifi.parse_netsh(NETSH)[2]["auth"])

    def test_several_transmitters_of_one_name(self):
        text = f"SSID 1 : Net-A\n    Authentication : WPA3-Personal\n    BSSID 1 : {B1}\n  Signal : 70%\n  Channel : 1\n" \
               f"    BSSID 2 : {B2}\n  Signal : 20%\n  Channel : 36\n"
        aps = wifi.parse_netsh(text)
        self.assertEqual([(a["ssid"], a["bssid"], a["signal"], a["auth"]) for a in aps],
                         [("Net-A", B1, 70, "WPA3-Personal"), ("Net-A", B2, 20, "WPA3-Personal")])

    def test_transmitter_without_signal_or_address_is_dropped(self):
        text = f"SSID 1 : Net-A\n    BSSID 1 : {B1}\n  Channel : 1\n    BSSID 2 : not-a-mac\n  Signal : 50%\n" \
               f"    BSSID 3 : {B3}\n  Signal : 40%\n"
        self.assertEqual([a["bssid"] for a in wifi.parse_netsh(text)], [B3])

    def test_signal_is_kept_within_0_100(self):
        text = f"SSID 1 : Net-A\n    BSSID 1 : {B1}\n  Signal : 250%\n    BSSID 2 : {B2}\n  Signal : 0%\n"
        self.assertEqual([a["signal"] for a in wifi.parse_netsh(text)], [100, 0])

    def test_dashes_in_the_address_and_no_channel(self):
        text = "SSID 1 : Net-A\n    BSSID 1 : 02-00-00-00-00-0A\n  Signal : 50%\n"
        (a,) = wifi.parse_netsh(text)
        self.assertEqual((a["bssid"], a["channel"], a["band"]), ("02-00-00-00-00-0a", None, None))

    def test_lines_before_the_first_network_are_ignored(self):
        text = "Signal : 99%\nChannel : 5\n" + f"SSID 1 : Net-A\n    BSSID 1 : {B1}\n  Signal : 50%\n"
        (a,) = wifi.parse_netsh(text)
        self.assertEqual((a["signal"], a["channel"]), (50, None))

    def test_windows_11_bss_load_block_does_not_overwrite_signal_and_channel(self):
        # was a bug: any later line with «%» replaces the signal and any line with «channel»/«анал»
        # and a number replaces the channel. Windows 11 prints «Channel Utilization: 25 (9 %)» under each BSSID
        # (RU: «Использование канала»), so the AP reads as signal 9 %, channel 25 instead of 81 %, channel 44.
        (a,) = wifi.parse_netsh(NETSH_WIN11)
        self.assertEqual((a["signal"], a["channel"]), (81, 44))


class LocationTest(unittest.TestCase):
    def test_needs_location(self):
        self.assertFalse(wifi.needs_location(None))
        self.assertFalse(wifi.needs_location(""))
        self.assertTrue(wifi.needs_location("start ms-settings:privacy-location"))
        self.assertTrue(wifi.needs_location("Включите службы определения расположения"))
        self.assertFalse(wifi.needs_location("Location services note\nBSSID 1 : " + B1))   # networks were listed anyway

    def test_notes_and_settings_link(self):
        self.assertTrue(wifi.is_location_note(wifi.LOCATION_NOTE))
        self.assertFalse(wifi.is_location_note("No networks visible"))
        self.assertFalse(wifi.is_location_note(None))
        with mock.patch.object(wifi, "is_macos", return_value=False):
            self.assertEqual(wifi.location_settings_uri(), wifi.LOCATION_SETTINGS_URI)
        with mock.patch.object(wifi, "is_macos", return_value=True):
            self.assertEqual(wifi.location_settings_uri(), wifi.MAC_LOCATION_URI)


class WindowsScanTest(unittest.TestCase):
    def scan(self, text):
        with mock.patch.object(wifi, "is_windows", return_value=True), mock.patch.object(wifi, "_run_netsh", return_value=text):
            return wifi.scan()

    def test_netsh_silent(self):
        aps, note = self.scan("")
        self.assertEqual(aps, [])
        self.assertIn("netsh returned nothing", note)

    def test_no_adapter_en_and_ru(self):
        for text in ("There is no wireless interface on the system.", "В системе нет беспроводного интерфейса."):
            aps, note = self.scan(text)
            self.assertEqual((aps, note), ([], "No Wi-Fi interface on this machine"))

    def test_nothing_in_the_air(self):
        aps, note = self.scan("Interface name : Wi-Fi\nThere are 0 networks currently visible.\n")
        self.assertEqual(aps, [])
        self.assertIn("No networks visible", note)

    def test_networks(self):
        aps, note = self.scan(NETSH)
        self.assertIsNone(note)
        self.assertEqual([a["bssid"] for a in aps], [B1, B2, B3])

    def test_run_netsh_decodes_the_console_page(self):
        with mock.patch.object(wifi.subprocess, "run", return_value=proc("Канал : 11".encode("cp866"))) as run:
            self.assertEqual(wifi._run_netsh(), "Канал : 11")
        self.assertEqual(run.call_args[0][0], ["netsh", "wlan", "show", "networks", "mode=bssid"])

    def test_run_netsh_missing_or_hanging(self):
        with mock.patch.object(wifi.subprocess, "run", side_effect=FileNotFoundError()):
            self.assertEqual(wifi._run_netsh(), "")
        with mock.patch.object(wifi.subprocess, "run", side_effect=subprocess.TimeoutExpired("netsh", 25)):
            self.assertEqual(wifi._run_netsh(), "")
        with mock.patch.object(wifi.subprocess, "run", return_value=proc(None)):
            self.assertEqual(wifi._run_netsh(), "")

    def test_scan_picks_the_reader_of_the_system(self):
        with mock.patch.object(wifi, "is_windows", return_value=False), mock.patch.object(wifi, "is_macos", return_value=True), \
                mock.patch.object(wifi, "_scan_macos", return_value=([], "mac")) as m:
            self.assertEqual(wifi.scan(), ([], "mac"))
            m.assert_called_once()
        with mock.patch.object(wifi, "is_windows", return_value=False), mock.patch.object(wifi, "is_macos", return_value=False), \
                mock.patch.object(wifi, "_scan_linux", return_value=([], "linux")):
            self.assertEqual(wifi.scan(), ([], "linux"))


class MacTest(unittest.TestCase):
    def net(self, name="Net-A", channel="36 (5GHz, 80MHz)", signal="-60 dBm / -90 dBm", **kw):
        d = {"_name": name, "spairport_network_channel": channel, "spairport_signal_noise": signal}
        d.update(kw)
        return d

    def sp(self, *nets, current=None):
        iface = {"spairport_airport_other_local_wireless_networks": list(nets)}
        if current is not None:
            iface["spairport_current_network_information"] = current
        return {"SPAirPortDataType": [{"spairport_airport_interfaces": [iface]}]}

    def test_rssi_garbage(self):
        self.assertIsNone(wifi.rssi_to_pct("loud"))
        self.assertEqual(wifi.rssi_to_pct("-60"), 80)
        self.assertEqual(wifi.rssi_to_pct(-120), 0)

    def test_pseudo_bssid_is_stable_distinct_and_locally_administered(self):
        a = wifi._pseudo_bssid("Net-A", 36)
        self.assertEqual(a, wifi._pseudo_bssid("Net-A", 36))
        self.assertNotEqual(a, wifi._pseudo_bssid("Net-A", 40))
        self.assertNotEqual(a, wifi._pseudo_bssid("Net-B", 36))
        self.assertRegex(a, r"^02(:[0-9a-f]{2}){5}$")

    def test_system_profiler_empty(self):
        self.assertEqual(wifi.parse_system_profiler(None), [])
        self.assertEqual(wifi.parse_system_profiler({}), [])
        self.assertEqual(wifi.parse_system_profiler(self.sp()), [])

    def test_system_profiler_fields(self):
        (a,) = wifi.parse_system_profiler(self.sp(self.net(spairport_security_mode="spairport_security_mode_wpa2_personal",
                                                           spairport_network_phymode="802.11ac")))
        self.assertEqual((a["ssid"], a["signal"], a["channel"], a["band"], a["radio"], a["auth"]),
                         ("Net-A", 80, 36, "5 GHz", "802.11ac", "wpa2 personal"))

    def test_system_profiler_redacted_name_and_bare_channel(self):
        aps = wifi.parse_system_profiler(self.sp(self.net(name="<redacted>", channel="11"), self.net(name="", channel="")))
        self.assertEqual([(a["ssid"], a["channel"], a["band"], a["auth"]) for a in aps],
                         [(None, 11, "2.4 GHz", None), (None, None, None, None)])

    def test_system_profiler_current_network_is_included(self):
        aps = wifi.parse_system_profiler(self.sp(self.net("Net-B", "1 (2GHz, 20MHz)"), current=self.net("Net-A")))
        self.assertEqual([a["ssid"] for a in aps], ["Net-B", "Net-A"])
        aps = wifi.parse_system_profiler(self.sp(current="spairport_status_not_connected"))
        self.assertEqual(aps, [])

    def scan_macos(self, stdout=None, error=None):
        run = mock.patch.object(wifi.subprocess, "run", side_effect=error) if error else \
            mock.patch.object(wifi.subprocess, "run", return_value=proc(stdout))
        with mock.patch.object(wifi, "_scan_corewlan", return_value=None), run:
            return wifi._scan_macos()

    def test_corewlan_answer_is_used_when_available(self):
        with mock.patch.object(wifi, "_scan_corewlan", return_value=(["ap"], None)), mock.patch.object(wifi.subprocess, "run") as run:
            self.assertEqual(wifi._scan_macos(), (["ap"], None))
            run.assert_not_called()

    def test_fallback_to_system_profiler(self):
        aps, note = self.scan_macos(json.dumps(self.sp(self.net())).encode())
        self.assertIsNone(note)
        self.assertEqual(aps[0]["ssid"], "Net-A")

    def test_fallback_all_names_hidden_means_no_location_permission(self):
        aps, note = self.scan_macos(json.dumps(self.sp(self.net("<redacted>"), self.net("<redacted>", "1"))).encode())
        self.assertEqual((aps, note), ([], wifi.MAC_LOCATION_NOTE))

    def test_fallback_nothing_or_broken_output(self):
        aps, note = self.scan_macos(b"")
        self.assertEqual(aps, [])
        self.assertIn("Сетей не видно", note)
        aps, note = self.scan_macos(b"not json")
        self.assertEqual(aps, [])
        self.assertTrue(note.startswith("system_profiler:"))
        aps, note = self.scan_macos(error=subprocess.TimeoutExpired("system_profiler", 40))
        self.assertEqual(aps, [])
        self.assertTrue(note.startswith("system_profiler:"))

    def test_corewlan_not_installed(self):
        with mock.patch.dict(sys.modules, {"CoreWLAN": None}):
            self.assertIsNone(wifi._scan_corewlan())

    def test_corewlan_no_interface_and_scan_error(self):
        client = types.SimpleNamespace(interface=lambda: None)
        fake = types.SimpleNamespace(CWWiFiClient=types.SimpleNamespace(sharedWiFiClient=lambda: client))
        with mock.patch.dict(sys.modules, {"CoreWLAN": fake}):
            aps, note = wifi._scan_corewlan()
        self.assertEqual(aps, [])
        self.assertIn("нет Wi-Fi", note)
        err = types.SimpleNamespace(localizedDescription=lambda: "busy")
        iface = types.SimpleNamespace(scanForNetworksWithName_error_=lambda *_: (None, err))
        client = types.SimpleNamespace(interface=lambda: iface)
        fake = types.SimpleNamespace(CWWiFiClient=types.SimpleNamespace(sharedWiFiClient=lambda: client))
        with mock.patch.dict(sys.modules, {"CoreWLAN": fake}):
            self.assertEqual(wifi._scan_corewlan(), ([], "CoreWLAN: busy"))


class LinuxTest(unittest.TestCase):
    def scan(self, out):
        with mock.patch.object(wifi.subprocess, "run", return_value=types.SimpleNamespace(stdout=out)):
            return wifi._scan_linux()

    def test_rows(self):
        out = "02\\:00\\:00\\:00\\:00\\:01:Net-A:72:36\n02\\:00\\:00\\:00\\:00\\:02::40:6\n"
        aps, note = self.scan(out)
        self.assertIsNone(note)
        self.assertEqual([(a["bssid"], a["ssid"], a["signal"], a["channel"], a["band"]) for a in aps],
                         [(B1, "Net-A", 72, 36, "5 GHz"), (B2, None, 40, 6, "2.4 GHz")])

    def test_broken_rows_are_skipped(self):
        out = "garbage\n02\\:00\\:00\\:00\\:00\\:01:Net-A:loud:36\n02\\:00\\:00\\:00\\:00\\:02:Net-B:40:\n"
        aps, _note = self.scan(out)
        self.assertEqual([(a["ssid"], a["channel"], a["band"]) for a in aps], [("Net-B", None, None)])

    def test_nothing_visible_and_no_nmcli(self):
        self.assertEqual(self.scan(""), ([], "No networks visible"))
        with mock.patch.object(wifi.subprocess, "run", side_effect=FileNotFoundError()):
            aps, note = wifi._scan_linux()
        self.assertEqual(aps, [])
        self.assertIn("nmcli missing", note)

    def test_colon_in_the_network_name(self):
        # was a bug: nmcli escapes «:» inside values as «\:»; the parser turns every «\:» into «§»
        # to split the line and restores it only in the BSSID, so the name «Net:A» comes out as «Net§A».
        aps, _note = self.scan("02\\:00\\:00\\:00\\:00\\:01:Net\\:A:72:36\n")
        self.assertEqual(aps[0]["ssid"], "Net:A")


class CurrentSsidTest(unittest.TestCase):
    def test_parse_skips_the_bssid_line_and_keeps_inner_spaces(self):
        text = f"    Name                   : Wi-Fi\n    BSSID                  : {B1}\n    SSID                   : Net A 5G  \n"
        self.assertEqual(wifi.parse_current_ssid(text), "Net A 5G")
        self.assertIsNone(wifi.parse_current_ssid(f"    BSSID : {B1}\n"))
        self.assertIsNone(wifi.parse_current_ssid(""))

    def test_windows(self):
        out = "    SSID                   : Net-A\n".encode("cp866")
        with mock.patch.object(wifi, "is_windows", return_value=True), \
                mock.patch.object(wifi.subprocess, "run", return_value=proc(out)) as run:
            self.assertEqual(wifi.current_ssid(), "Net-A")
        self.assertEqual(run.call_args[0][0], ["netsh", "wlan", "show", "interfaces"])

    def test_linux_takes_the_active_row(self):
        with mock.patch.object(wifi, "is_windows", return_value=False), mock.patch.object(wifi, "is_macos", return_value=False):
            with mock.patch.object(wifi.subprocess, "run", return_value=proc(b"no:Net-B\nyes:Net-A\n")):
                self.assertEqual(wifi.current_ssid(), "Net-A")
            with mock.patch.object(wifi.subprocess, "run", return_value=proc(b"no:Net-B\n")):
                self.assertIsNone(wifi.current_ssid())
            with mock.patch.object(wifi.subprocess, "run", return_value=proc(b"yes:\n")):
                self.assertIsNone(wifi.current_ssid())

    def test_macos_falls_back_to_ipconfig(self):
        with mock.patch.object(wifi, "is_windows", return_value=False), mock.patch.object(wifi, "is_macos", return_value=True), \
                mock.patch.dict(sys.modules, {"CoreWLAN": None}), \
                mock.patch.object(wifi.subprocess, "run", return_value=proc(b"  BSSID : x\n  SSID : Net-A\n")):
            self.assertEqual(wifi.current_ssid(), "Net-A")

    def test_never_raises(self):
        with mock.patch.object(wifi, "is_windows", return_value=True), mock.patch.object(wifi.subprocess, "run", side_effect=OSError()):
            self.assertIsNone(wifi.current_ssid())


if __name__ == "__main__":
    unittest.main()

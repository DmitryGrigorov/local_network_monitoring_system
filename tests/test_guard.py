"""Protection checks of this PC and of the owner's Wi-Fi: parsers on sample OS output, the rules
for encryption / look-alike points / channel / password. No OS command is run: guard._out is replaced.
python -m unittest discover -s tests"""
import gc
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from backend import guard, lan, store  # noqa: E402

NOW = 2_000_000_000.0
DAY = 86400
B1, B2, B3 = "02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:03"
GOOD_PW = "Invented-long-phrase-7"

FW_ON = "Domain Profile Settings:\n----\nState    ON\n\nPrivate Profile Settings:\n----\nState    ON\n\nPublic Profile Settings:\n----\nState    ON\nOk.\n"
FW_PUBLIC_OFF = FW_ON.replace("Public Profile Settings:\n----\nState    ON", "Public Profile Settings:\n----\nState    OFF")
AV_OK = "rt=True\nage=1\n"


def ap(bssid=B1, ssid="Net-A", auth="WPA2-Personal", signal=70, channel=6, band="2.4 GHz", age=10, known_days=30):
    return {"ssid": ssid, "bssid": bssid, "auth": auth, "signal": signal, "channel": channel, "band": band,
            "last_ts": NOW - age, "first_seen": NOW - known_days * DAY}


def status(items):
    return {i["key"]: i["status"] for i in items}


def item(items, key):
    return next(i for i in items if i["key"] == key)


class ParseFirewallTest(unittest.TestCase):
    def test_all_profiles(self):
        self.assertEqual(guard.parse_firewall(FW_PUBLIC_OFF),
                         {"Domain Profile Settings": True, "Private Profile Settings": True, "Public Profile Settings": False})

    def test_russian_words_for_off(self):
        text = "Параметры частного профиля:\n----\nСостояние    ОТКЛЮЧИТЬ\n\nПараметры общего профиля:\n----\nСостояние    Выкл\n"
        self.assertEqual(list(guard.parse_firewall(text).values()), [False, False])

    def test_only_the_first_state_line_of_a_profile_counts(self):
        text = "Domain Profile Settings:\n----\nState    OFF\nRemoteManagement    ON\n"
        self.assertEqual(guard.parse_firewall(text), {"Domain Profile Settings": False})

    def test_profile_without_a_readable_state_is_left_out(self):
        text = "Domain Profile Settings:\n----\nState    Unknown\n"
        self.assertEqual(guard.parse_firewall(text), {})

    def test_empty_and_unrelated_output(self):
        self.assertEqual(guard.parse_firewall(""), {})
        self.assertEqual(guard.parse_firewall("The requested operation requires elevation.\n"), {})

    def test_state_before_any_profile_is_ignored(self):
        self.assertEqual(guard.parse_firewall("State    ON\n"), {})


class ParseListeningTest(unittest.TestCase):
    def test_linux_netstat(self):
        text = ("Proto Recv-Q Send-Q Local Address           Foreign Address         State\n"
                "tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN\n"
                "tcp        0      0 127.0.0.1:631           0.0.0.0:*               LISTEN\n"
                "tcp6       0      0 :::8080                 :::*                    LISTEN\n"
                "tcp6       0      0 ::1:6010                :::*                    LISTEN\n"
                "udp        0      0 0.0.0.0:5353            0.0.0.0:*\n")
        self.assertEqual(guard.parse_listening(text), {22, 8080})

    def test_only_listening_tcp_sockets_count(self):
        text = ("  TCP    192.168.50.20:50123    10.99.0.5:443    ESTABLISHED\n"
                "  UDP    0.0.0.0:5353           *:*\n"
                "  TCP    192.168.50.20:139      0.0.0.0:0        LISTENING\n")
        self.assertEqual(guard.parse_listening(text), {139})

    def test_loopback_in_every_spelling_is_skipped(self):
        text = ("  TCP    127.0.0.1:8200    0.0.0.0:0    LISTENING\n"
                "  TCP    127.0.0.53:53     0.0.0.0:0    LISTENING\n"
                "  TCP    [::1]:8200        [::]:0       LISTENING\n"
                "tcp4  0  0  localhost.631  *.*  LISTEN\n")
        self.assertEqual(guard.parse_listening(text), set())

    def test_same_port_on_v4_and_v6_is_one_port(self):
        text = "  TCP    0.0.0.0:445    0.0.0.0:0    LISTENING\n  TCP    [::]:445    [::]:0    LISTENING\n"
        self.assertEqual(guard.parse_listening(text), {445})

    def test_junk(self):
        self.assertEqual(guard.parse_listening(""), set())
        self.assertEqual(guard.parse_listening("Active Connections\n\n  Proto  Local Address\ntcp LISTEN\n"), set())

    def test_looks_like_an_address(self):
        self.assertEqual([guard._looks_addr(t) for t in ("0.0.0.0:445", "*.5000", "[::]:22", "0", "445", "LISTEN", "*.*")],
                         [True, True, True, False, False, False, False])


class AuthLevelTest(unittest.TestCase):
    def test_modern(self):
        for a in ("WPA2-Personal", "WPA3-Personal", "wpa2 personal", "WPA2-Enterprise", "WPA3 SAE", "OWE", "wpa3 transition"):
            self.assertEqual(guard.auth_level(a), "ok", a)

    def test_weak(self):
        for a in ("Open", "Открытая", "WEP", "None", "нет"):
            self.assertEqual(guard.auth_level(a), "weak", a)

    def test_old(self):
        for a in ("WPA-Personal", "WPA-Enterprise", "wpa personal", "WPA", " wpa ", "TKIP"):
            self.assertEqual(guard.auth_level(a), "old", a)

    def test_unknown(self):
        for a in (None, "", "   ", "802.1x", "?"):
            self.assertEqual(guard.auth_level(a), "unknown", a)


class PasswordIssueTest(unittest.TestCase):
    def test_nothing_to_judge(self):
        self.assertIsNone(guard.password_issue(None))
        self.assertIsNone(guard.password_issue(""))

    def test_each_reason(self):
        cases = [("abc12", "короче 8"), ("PassWord", "самых частых"), ("QWERTY123", "самых частых"),
                 ("0412198755", "только цифры"), ("aaaabbbbcccc", "почти одинаковые"), ("Kx7#mQ2pL", "короче 12")]
        for pw, reason in cases:
            self.assertIn(reason, guard.password_issue(pw) or "", pw)

    def test_boundaries(self):
        self.assertIn("короче 8", guard.password_issue("Kx7#mQ2"))            # 7
        self.assertIn("короче 12", guard.password_issue("Kx7#mQ2pLw9"))       # 11
        self.assertIsNone(guard.password_issue("Kx7#mQ2pLw9z"))               # 12
        self.assertIsNone(guard.password_issue("314159265358979"))            # long digit strings are not «a date»

    def test_good_password(self):
        self.assertIsNone(guard.password_issue(GOOD_PW))


class WifiChecksTest(unittest.TestCase):
    def checks(self, nets, own=("Net-A",), password=GOOD_PW):
        return guard.wifi_checks(list(own), password, nets, NOW)

    def test_no_own_name_configured(self):
        for own in (None, [], ["", None]):
            (i,) = guard.wifi_checks(own, GOOD_PW, [ap()], NOW)
            self.assertEqual((i["key"], i["status"]), ("wifi.own", "unknown"))

    def test_own_network_never_heard(self):
        items = self.checks([ap(ssid="Net-B")])
        self.assertEqual(status(items), {"wifi.Net-A.seen": "unknown", "wifi.password": "ok"})

    def test_healthy_network(self):
        items = self.checks([ap()])
        self.assertEqual(status(items), {"wifi.Net-A.enc": "ok", "wifi.Net-A.twin": "ok", "wifi.Net-A.air": "ok", "wifi.password": "ok"})
        self.assertEqual(item(items, "wifi.Net-A.air")["detail"], "слышно точек: 1, лучший сигнал 70%")
        self.assertTrue(all(i["fix"] is None for i in items))

    def test_each_own_name_is_checked(self):
        items = self.checks([ap(), ap(B2, "Net-A-5G", channel=36, band="5 GHz")], own=("Net-A", "Net-A-5G"))
        self.assertEqual(status(items)["wifi.Net-A-5G.enc"], "ok")
        self.assertEqual(len([i for i in items if i["key"] == "wifi.password"]), 1)

    def test_foreign_networks_do_not_affect_the_verdict(self):
        items = self.checks([ap(), ap(B2, "Net-B", auth="Open")])
        self.assertEqual(status(items)["wifi.Net-A.enc"], "ok")
        self.assertEqual(status(items)["wifi.Net-A.twin"], "ok")

    def test_old_encryption_is_a_warning_with_a_fix(self):
        i = item(self.checks([ap(auth="WPA-Personal")]), "wifi.Net-A.enc")
        self.assertEqual(i["status"], "warn")
        self.assertIn("WPA-Personal", i["detail"])
        self.assertIsNotNone(i["fix"])

    def test_unreadable_encryption(self):
        self.assertEqual(status(self.checks([ap(auth=None)]))["wifi.Net-A.enc"], "unknown")

    def test_one_weak_transmitter_makes_the_whole_name_bad(self):
        st = status(self.checks([ap(), ap(B2, auth="WEP")]))
        self.assertEqual((st["wifi.Net-A.enc"], st["wifi.Net-A.twin"]), ("bad", "bad"))

    def test_same_security_unknown_on_one_point_is_not_a_twin(self):
        st = status(self.checks([ap(), ap(B2, auth=None)]))
        self.assertEqual(st["wifi.Net-A.twin"], "ok")

    def test_new_transmitter_next_to_an_old_one_is_a_warning(self):
        i = item(self.checks([ap(), ap(B2, known_days=0.5)]), "wifi.Net-A.twin")
        self.assertEqual(i["status"], "warn")
        self.assertIn(B2, i["detail"])
        self.assertNotIn(B1, i["detail"])

    def test_brand_new_network_is_not_its_own_twin(self):
        self.assertEqual(status(self.checks([ap(known_days=0.1)]))["wifi.Net-A.twin"], "ok")
        self.assertEqual(status(self.checks([ap(known_days=0.1), ap(B2, known_days=0.2)]))["wifi.Net-A.twin"], "ok")

    def test_not_heard_right_now(self):
        i = item(self.checks([ap(age=90)]), "wifi.Net-A.air")
        self.assertEqual(i["status"], "warn")
        self.assertEqual(status(self.checks([ap(age=89)]))["wifi.Net-A.air"], "ok")

    def test_best_signal_of_the_live_points(self):
        items = self.checks([ap(signal=40), ap(B2, signal=85), ap(B3, signal=99, age=500)])
        self.assertEqual(item(items, "wifi.Net-A.air")["detail"], "слышно точек: 2, лучший сигнал 85%")

    def crowd(self, n, channel=6):
        return [ap(f"02:00:00:00:01:{i:02x}", f"Neighbour-{i}", signal=90, channel=channel) for i in range(n)]

    def test_noisy_channel_is_flagged_with_the_calmer_one(self):
        items = self.checks([ap()] + self.crowd(4))
        i = item(items, "wifi.Net-A.ch2.4 GHz")
        self.assertEqual((i["status"], i["detail"]), ("warn", "канал 6 шумный, свободнее 1"))

    def test_a_few_neighbours_are_not_noise(self):
        items = self.checks([ap()] + self.crowd(2))
        self.assertNotIn("wifi.Net-A.ch2.4 GHz", status(items))

    def test_already_on_the_calmest_channel(self):
        items = self.checks([ap(channel=1)] + self.crowd(4, channel=6) + self.crowd(4, channel=11))
        self.assertFalse([k for k in status(items) if ".ch" in k])

    def test_broken_channel_data_does_not_lose_the_other_checks(self):
        with mock.patch.object(guard.channels, "analyze", side_effect=RuntimeError("boom")):
            self.assertEqual(status(self.checks([ap()]))["wifi.Net-A.air"], "ok")

    def test_password_verdicts(self):
        weak = item(self.checks([ap()], password="12345678"), "wifi.password")
        self.assertEqual(weak["status"], "warn")
        ok = item(self.checks([ap()]), "wifi.password")
        self.assertEqual((ok["status"], ok["detail"]), ("ok", f"{len(GOOD_PW)} символов, не из частых"))
        self.assertNotIn(GOOD_PW, str(self.checks([ap()])))                   # the password itself is never echoed
        for missing in (None, ""):
            self.assertEqual(item(self.checks([ap()], password=missing), "wifi.password")["status"], "unknown")


class WifiChecksFromStoreTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.p = mock.patch.object(store, "_DB_PATH", os.path.join(self.tmp.name, "t.db"))
        self.p.start()
        store.init()

    def tearDown(self):
        self.p.stop()
        gc.collect()                      # sqlite handles are closed by the collector; Windows won't delete an open file
        self.tmp.cleanup()

    def test_survey_from_the_store_is_used_when_no_list_is_given(self):
        store.upsert_network({"bssid": B1, "ssid": "Net-A", "signal": 64, "auth": "WPA3-Personal", "band": "5 GHz", "channel": 36}, "")
        items = guard.wifi_checks(["Net-A"], None)
        st = status(items)
        self.assertEqual((st["wifi.Net-A.enc"], st["wifi.Net-A.air"], st["wifi.password"]), ("ok", "ok", "unknown"))
        self.assertIn("64%", item(items, "wifi.Net-A.air")["detail"])


class PcChecksTest(unittest.TestCase):
    def run_checks(self, win=True, mac=False, firewall=FW_ON, netstat="  TCP    0.0.0.0:8200    0.0.0.0:0    LISTENING\n",
                   av=AV_OK, net={"id": "gw:x"}):
        def out(cmd, timeout=15):
            if cmd[0] == "netsh" or "socketfilterfw" in cmd[0]:
                return firewall
            if cmd[0] == "netstat":
                return netstat
            if cmd[0] == "powershell":
                return av
            raise AssertionError(f"unexpected command {cmd}")
        with mock.patch.object(guard, "_IS_WIN", win), mock.patch.object(guard, "_IS_MAC", mac), \
                mock.patch.object(guard, "_out", side_effect=out) as o, \
                mock.patch.object(lan, "current_network", return_value=net):
            items = guard.pc_checks()
        self.commands = [c.args[0][0] for c in o.call_args_list]
        return items

    def test_healthy_windows_pc(self):
        items = self.run_checks()
        self.assertEqual(status(items), {"pc.firewall": "ok", "pc.services": "ok", "pc.av": "ok"})
        self.assertEqual(item(items, "pc.firewall")["detail"], "включён во всех профилях (3)")
        self.assertEqual(item(items, "pc.services")["detail"], "опасных нет (слушает портов: 1)")

    def test_firewall_profile_switched_off(self):
        i = item(self.run_checks(firewall=FW_PUBLIC_OFF), "pc.firewall")
        self.assertEqual((i["status"], i["detail"]), ("bad", "выключен: Public Profile Settings"))
        self.assertIsNotNone(i["fix"])

    def test_firewall_unreadable(self):
        self.assertEqual(status(self.run_checks(firewall=""))["pc.firewall"], "unknown")

    def test_dangerous_service_open_to_the_network(self):
        netstat = "  TCP    0.0.0.0:3389    0.0.0.0:0    LISTENING\n  TCP    0.0.0.0:445    0.0.0.0:0    LISTENING\n"
        i = item(self.run_checks(netstat=netstat), "pc.services")
        self.assertEqual(i["status"], "bad")
        self.assertIn("3389 RDP", i["detail"])
        self.assertNotIn("445", i["detail"])
        self.assertIsNotNone(i["fix"])

    def test_usual_windows_shares_are_named_but_not_an_alarm(self):
        i = item(self.run_checks(netstat="  TCP    0.0.0.0:445    0.0.0.0:0    LISTENING\n"), "pc.services")
        self.assertEqual(i["status"], "ok")
        self.assertIn("445 SMB", i["detail"])

    def test_dangerous_port_on_loopback_only_is_fine(self):
        i = item(self.run_checks(netstat="  TCP    127.0.0.1:3389    0.0.0.0:0    LISTENING\n"), "pc.services")
        self.assertEqual(i["status"], "unknown")                              # nothing listens beyond loopback

    def test_netstat_silent(self):
        self.assertEqual(status(self.run_checks(netstat=""))["pc.services"], "unknown")

    def test_antivirus_states(self):
        self.assertEqual(status(self.run_checks(av="rt=False\nage=0\n"))["pc.av"], "warn")
        old = item(self.run_checks(av="rt=True\nage=8\n"), "pc.av")
        self.assertEqual((old["status"], old["detail"]), ("warn", "базы не обновлялись 8 дн."))
        self.assertEqual(status(self.run_checks(av="rt=True\nage=7\n"))["pc.av"], "ok")
        self.assertEqual(status(self.run_checks(av="rt=True\n"))["pc.av"], "ok")
        self.assertNotIn("pc.av", status(self.run_checks(av="")))             # PowerShell did not answer: no verdict

    def test_not_on_a_home_network(self):
        st = status(self.run_checks(net=None))
        self.assertEqual(st["pc.net"], "unknown")
        self.assertNotIn("pc.net", status(self.run_checks()))

    def test_macos_firewall_states_and_no_defender(self):
        for text, want in (("Firewall is enabled. (State = 1)", "ok"), ("Firewall is disabled. (State = 0)", "warn"), ("", "unknown")):
            items = self.run_checks(win=False, mac=True, firewall=text)
            self.assertEqual(status(items)["pc.firewall"], want, text)
            self.assertNotIn("pc.av", status(items))
            self.assertNotIn("powershell", self.commands)

    def test_other_systems_check_services_only(self):
        items = self.run_checks(win=False, mac=False)
        self.assertEqual(list(status(items)), ["pc.services"])
        self.assertEqual(self.commands, ["netstat"])


class OutTest(unittest.TestCase):
    def test_output_is_decoded_from_the_console_page(self):
        done = mock.Mock(stdout="Состояние ВКЛЮЧИТЬ".encode("cp866"))
        with mock.patch.object(guard.subprocess, "run", return_value=done) as run:
            self.assertEqual(guard._out(["netsh", "x"]), "Состояние ВКЛЮЧИТЬ")
        self.assertEqual(run.call_args.kwargs["timeout"], 15)

    def test_missing_or_hanging_command_gives_empty_text(self):
        with mock.patch.object(guard.subprocess, "run", side_effect=FileNotFoundError()):
            self.assertEqual(guard._out(["nope"]), "")
        with mock.patch.object(guard.subprocess, "run", return_value=mock.Mock(stdout=None)):
            self.assertEqual(guard._out(["quiet"]), "")


if __name__ == "__main__":
    unittest.main()

"""Settings, router report parsers, protection checks and the night-watch state machine."""
import gc
import json
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from backend import guard, journal, notify, router, secretbox, settings, store, traffic, watch  # noqa: E402

LANSEC = """🛡 Безопасность домашней сети
01.02 12:00 · проверка со стороны роутера, только чтение

📱 Устройства
  MyPC · 192.168.1.50
⚠️ новое: без-имени · 192.168.1.77 · MAC aa:bb:cc:dd:ee:ff
  всего: 2

🌍 Доступ из интернета
✅ входящие из wan закрыты (REJECT)
✅ пробросов портов нет

🔐 Вход в роутер
⚠️ SSH пускает по паролю (лучше только по ключу)
✅ ttyd выключен

🕵 Подозрительные обращения за 24 ч
⚠️ есть:
  Mac:
    example.xyz — 40 обращ., 9 ч из 24, однодневка
ℹ️ Серверы вида nl700.* — так перебирает серверы VPN-клиент.

⚠️ Итог: предупреждений — 3.
"""

PROXIES = {"proxies": {
    "GLOBAL": {"type": "Fallback", "now": "direct-out", "all": ["direct-out"]},
    "direct-out": {"type": "Direct", "history": []},
    "First__section": {"type": "Selector", "now": "First__section__auto", "all": ["First__section__auto", "direct-out"]},
    "First__section__auto": {"type": "URLTest", "now": "🇺🇳node-a_10.0.0.2-2", "all": ["🇺🇳node-a_10.0.0.2-2", "node-b_10.0.0.2-2"]},
    "🇺🇳node-a_10.0.0.2-2": {"type": "VLESS", "history": [{"delay": 144}]},
    "node-b_10.0.0.2-2": {"type": "VLESS", "history": [{"delay": 0}]},
    "Second__section": {"type": "Selector", "now": "🇺🇳node-a_10.0.0.2", "all": ["🇺🇳node-a_10.0.0.2"]},
    "🇺🇳node-a_10.0.0.2": {"type": "VLESS", "history": []},
    "Dead__section": {"type": "Selector", "now": "node-c_10.0.0.3", "all": ["node-c_10.0.0.3"]},
    "node-c_10.0.0.3": {"type": "VLESS", "history": []},
}}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.p = mock.patch.object(store, "_DB_PATH", os.path.join(self.tmp.name, "t.db"))
        self.p.start()
        store.init()

    def tearDown(self):
        self.p.stop()
        gc.collect()                      # sqlite handles are closed by the collector; Windows won't delete an open file
        self.tmp.cleanup()


class SettingsTest(Base):
    def test_secret_never_public(self):
        settings.update({"tg": {"enabled": True, "token": "123:ABCDEF", "chat_id": "42"}})
        pub = settings.public()
        self.assertTrue(pub["tg"]["token_set"])
        self.assertNotIn("token", pub["tg"])
        self.assertNotIn("123:ABCDEF", str(store.get_state("settings")))     # stored protected, not as typed
        self.assertEqual(settings.secret("tg", "token"), "123:ABCDEF")

    def test_empty_secret_keeps_and_clear_erases(self):
        settings.update({"tg": {"token": "t1"}})
        settings.update({"tg": {"token": "", "chat_id": "7"}})
        self.assertEqual(settings.secret("tg", "token"), "t1")
        settings.update({"tg": {"token_clear": True}})
        self.assertEqual(settings.secret("tg", "token"), "")

    def test_unknown_keys_and_ranges(self):
        out = settings.update({"evil": {"x": 1}, "watch": {"interval": 5, "summary_hour": 99}, "router": {"cmd": "rm"}})
        self.assertNotIn("evil", out)
        self.assertNotIn("cmd", out["router"])
        self.assertEqual(out["watch"]["interval"], 60)
        self.assertEqual(out["watch"]["summary_hour"], 23)

    def test_secretbox_roundtrip(self):
        blob = secretbox.protect("пароль Wi‑Fi 123")
        self.assertNotIn("123", blob)
        self.assertEqual(secretbox.reveal(blob), "пароль Wi‑Fi 123")
        self.assertEqual(secretbox.reveal("garbage"), "")

    def test_wifi_password_per_router(self):
        store.set_netmeta("gw:aa", label="Дом", ssid="Home", secret=secretbox.protect("s3cret-long-pass"))
        store.set_netmeta("gw:aa", label="Дом 2")                # password untouched
        m = store.get_netmeta("gw:aa")
        self.assertEqual(m["label"], "Дом 2")
        self.assertEqual(secretbox.reveal(m["secret"]), "s3cret-long-pass")


class RouterTest(Base):
    def test_lansec(self):
        r = router.parse_lansec(LANSEC)
        self.assertEqual([s["title"] for s in r["sections"]],
                         ["Устройства", "Доступ из интернета", "Вход в роутер", "Подозрительные обращения за 24 ч"])
        self.assertEqual(r["warnings"], 3)
        self.assertIn("предупреждений", r["verdict"])
        sus = r["sections"][3]["lines"]
        self.assertEqual([l["level"] for l in sus], ["warn", "detail", "detail", "info"])

    def test_proxies(self):
        p = router.parse_proxies(PROXIES)
        sec = {s["name"]: s for s in p["sections"]}
        self.assertEqual((sec["First"]["now"], sec["First"]["delay"]), ("node-a", 144))
        self.assertEqual((sec["First"]["alive"], sec["First"]["total"]), (1, 2))      # «direct» is not a path
        self.assertEqual((sec["Dead"]["alive"], sec["Dead"]["total"]), (0, 1))
        self.assertEqual(p["paths"], 3)                                  # copies «-2» fold into one path
        self.assertEqual(p["dead"], ["node-b", "node-c"])
        self.assertNotIn("10.0.0", str(p))                               # node addresses stay on the router

    def test_beacons(self):
        quiet = "📡 Маячки в сети за 24 ч\n🎯 Чужих активных маячков нет\n\n👁 Под наблюдением — 1\n• a.example — раз в 1 мин · TV\n\n🔒 Заблокировано — 2 · держат 2 из 2\n• b.example — DNS\n"
        b = router.parse_beacons(quiet)
        self.assertEqual((b["foreign"], b["blocked_leak"], len(b["sections"])), ([], False, 3))
        loud = "📡 Маячки\n🎯 Сейчас активно трекают — 1\n• evil.example — раз в 1 мин · 97 раз · TV\n🔒 Заблокировано — 2 · держат 1 из 2\n"
        b = router.parse_beacons(loud)
        self.assertEqual((b["foreign"], b["blocked_leak"]), (["evil.example"], True))

    def test_current_ssid(self):
        from backend import wifi
        txt = "    Name      : Wi-Fi 2\n    SSID                   : Home_5G\n    BSSID                  : aa:bb:cc:dd:ee:ff\n"
        self.assertEqual(wifi.parse_current_ssid(txt), "Home_5G")
        self.assertIsNone(wifi.parse_current_ssid("There is no wireless interface"))

    def test_only_private_router_and_fixed_commands(self):
        settings.update({"router": {"enabled": True, "host": "8.8.8.8"}})
        self.assertIn("не адрес домашней сети", router.target()[2])
        self.assertFalse(router.run("lansec")["ok"])
        self.assertEqual(router.run("rm -rf /")["error"], "неизвестная команда")
        settings.update({"router": {"host": "192.168.1.1", "user": "root; reboot"}})
        self.assertIsNotNone(router.target()[2])
        self.assertEqual(router.view("x; reboot")["error"], "неизвестная команда")
        for _label, _about, cmd in router.VIEWS.values():   # only the «show» forms of the router tools
            self.assertRegex(cmd, r"^zb-[a-z]+ (show|probes|status)( 24)?$")
        for cmd in router.COMMANDS.values():          # nothing that writes or restarts
            for bad in ("uci set", "uci commit", "restart", "reload", "reboot", " rm ", "apply", "install"):
                self.assertNotIn(bad, cmd)

    def test_report_buttons_run_only_fixed_commands(self):
        self.assertEqual(set(router.REPORTS), {"beacons", "probes", "lansec", "report"})
        for name, (_label, cmd) in router.REPORTS.items():
            self.assertEqual(cmd, f"zb-tgcmd bg {name}")           # the router's own on-demand report, nothing else
        self.assertEqual(router.send_report("x; reboot")["error"], "неизвестный отчёт")
        settings.update({"router": {"enabled": True, "host": "192.168.1.1", "user": "root"}})
        done = mock.Mock(returncode=0, stdout="запущено\n".encode(), stderr=b"")
        with mock.patch("subprocess.run", return_value=done) as run, mock.patch("shutil.which", return_value="ssh"):
            self.assertTrue(router.send_report("beacons")["ok"])
            self.assertEqual(run.call_args[0][0][-1], "zb-tgcmd bg beacons")
        busy = mock.Mock(returncode=1, stdout="занято: уже собирается другой отчёт\n".encode(), stderr=b"")
        with mock.patch("subprocess.run", return_value=busy), mock.patch("shutil.which", return_value="ssh"):
            self.assertIn("занято", router.send_report("report")["error"])
        gone = mock.Mock(returncode=127, stdout=b"", stderr=b"ash: zb-tgcmd: not found\n")
        with mock.patch("subprocess.run", return_value=gone), mock.patch("shutil.which", return_value="ssh"):
            self.assertIn("нет zb-tgcmd", router.send_report("report")["error"])

    def test_disabled_router_is_not_called(self):
        with mock.patch("subprocess.run") as run:
            self.assertFalse(router.run("health")["ok"])
            run.assert_not_called()


class GuardTest(Base):
    def test_firewall(self):
        en = "Domain Profile Settings:\n-----\nState     ON\n\nPrivate Profile Settings:\n----\nState    OFF\n"
        self.assertEqual(guard.parse_firewall(en), {"Domain Profile Settings": True, "Private Profile Settings": False})
        ru = "Параметры профиля домена:\n-----\nСостояние      ВКЛЮЧИТЬ\n\nПараметры общего профиля:\n---\nСостояние    ВЫКЛЮЧИТЬ\n"
        self.assertEqual(list(guard.parse_firewall(ru).values()), [True, False])

    def test_listening(self):
        win = "  TCP    0.0.0.0:445     0.0.0.0:0   LISTENING\n  TCP    127.0.0.1:8200  0.0.0.0:0  LISTENING\n  TCP    [::]:3389  [::]:0  LISTENING\n"
        self.assertEqual(guard.parse_listening(win), {445, 3389})
        mac = "tcp4  0  0  *.5000   *.*   LISTEN\ntcp4  0  0  127.0.0.1.631  *.*  LISTEN\ntcp6  0  0  *.22  *.*  LISTEN\n"
        self.assertEqual(guard.parse_listening(mac), {5000, 22})

    def test_auth_and_password(self):
        self.assertEqual(guard.auth_level("WPA2-Personal"), "ok")
        self.assertEqual(guard.auth_level("WPA3-Личный"), "ok")
        self.assertEqual(guard.auth_level("Открыть"), "weak")
        self.assertEqual(guard.auth_level("WEP"), "weak")
        self.assertEqual(guard.auth_level("WPA-Personal"), "old")
        self.assertIsNotNone(guard.password_issue("12345678"))
        self.assertIsNotNone(guard.password_issue("89161234567"))
        self.assertIsNone(guard.password_issue("Korabl-plyvyot-2-severu"))

    def test_evil_twin(self):
        now = time.time()
        nets = [{"ssid": "Home", "bssid": "aa", "auth": "WPA2-Personal", "first_seen": now - 9e5, "last_ts": now, "signal": 80},
                {"ssid": "Home", "bssid": "bb", "auth": "Open", "first_seen": now - 60, "last_ts": now, "signal": 90}]
        st = {i["key"]: i["status"] for i in guard.wifi_checks(["Home"], "Korabl-plyvyot-2-severu", nets, now)}
        self.assertEqual(st["wifi.Home.twin"], "bad")
        self.assertEqual(st["wifi.Home.enc"], "bad")
        self.assertEqual(st["wifi.password"], "ok")
        ok = guard.wifi_checks(["Home"], None, nets[:1], now)
        self.assertEqual({i["key"]: i["status"] for i in ok}["wifi.Home.twin"], "ok")


class WatchTest(Base):
    def setUp(self):
        super().setUp()
        self.sent = []
        self.ps = mock.patch.object(notify, "send", side_effect=lambda t: self.sent.append(t) or True)
        self.ps.start()

    def tearDown(self):
        self.ps.stop()
        super().tearDown()

    def chk(self, status, detail="x"):
        return [watch.C("rt.singbox", "router", "sing-box", status, detail)]

    def test_debounce_then_one_alert_then_recovery(self):
        self.assertEqual(watch.apply(self.chk("ok")), [])
        self.assertEqual(watch.apply(self.chk("bad")), [])              # one failure is not an incident
        ev = watch.apply(self.chk("bad"))
        self.assertEqual([e[0] for e in ev], ["bad"])
        self.assertEqual(watch.apply(self.chk("bad")), [])              # reported once
        self.assertEqual(watch.apply(self.chk("unknown")), [])          # «не удалось измерить» clears nothing
        ev = watch.apply(self.chk("ok"))
        self.assertEqual([e[0] for e in ev], ["ok"])
        self.assertEqual(len(self.sent), 2)
        log = store.watch_log_since(0)
        self.assertEqual([e["status"] for e in reversed(log)], ["bad", "ok"])

    def test_flap_is_silent(self):
        for st in ("ok", "bad", "ok", "bad", "ok"):
            self.assertEqual(watch.apply(self.chk(st)), [])
        self.assertEqual(self.sent, [])

    def test_rule_off_means_no_telegram(self):
        settings.update({"rules": {"router": False}})
        watch.apply(self.chk("bad"))
        watch.apply(self.chk("bad"))
        self.assertEqual(self.sent, [])
        self.assertEqual(len(store.watch_log_since(0)), 1)              # the timeline still has it

    def test_warn_to_bad_escalates(self):
        watch.apply(self.chk("warn"))
        watch.apply(self.chk("warn"))
        ev = watch.apply(self.chk("bad"))
        self.assertEqual([e[0] for e in ev], ["bad"])

    def test_summary_and_ignore(self):
        watch.apply(self.chk("bad", "не запущен"))
        watch.apply(self.chk("bad", "не запущен"))
        text = watch.summary(1)
        self.assertIn("sing-box", text)
        self.assertIn("Сейчас не в порядке", text)
        self.assertTrue(watch._ignored(watch.C("route.sec.alpha", "routing", "Секция alpha", "bad", ""), ["alpha"]))

    def test_muted_device_stays_out_of_telegram(self):
        self.ps.stop()
        store.upsert_host("aa:bb", "192.168.1.5", "cam")
        store.set_host_rule("aa:bb", "mute")
        with mock.patch.object(notify, "send") as send:
            notify.alert("risky_port", "⚠ cam: открыт Telnet", mac="aa:bb")
            send.assert_not_called()
            notify.alert("risky_port", "⚠ tv: открыт ADB", mac=None)
            send.assert_called_once()
        self.ps.start()
        self.assertEqual(len(store.recent_events()), 2)

    def test_split_long_message(self):
        parts = notify.split("\n".join("строка %d" % i for i in range(900)))
        self.assertTrue(len(parts) > 1 and all(len(p) <= 3800 for p in parts))


class ApiGuardTest(Base):
    def call(self, path, headers):
        """One GET through the ASGI app without a server (and without starting the background loops)."""
        import asyncio
        import json
        from backend import app as appmod
        out = {}

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(msg):
            if msg["type"] == "http.response.start":
                out["status"] = msg["status"]
            elif msg["type"] == "http.response.body":
                out["body"] = out.get("body", b"") + msg.get("body", b"")
        scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "GET", "scheme": "http",
                 "path": path, "raw_path": path.encode(), "query_string": b"", "root_path": "",
                 "headers": [(k.encode(), v.encode()) for k, v in headers.items()],
                 "client": ("127.0.0.1", 5000), "server": ("127.0.0.1", 8200)}
        asyncio.run(appmod.app(scope, receive, send))
        return out["status"], json.loads(out["body"])

    def test_foreign_host_and_origin_refused(self):
        self.assertEqual(self.call("/api/settings", {"host": "evil.example"})[0], 403)
        self.assertEqual(self.call("/api/settings", {"host": "127.0.0.1:8200", "origin": "https://evil.example"})[0], 403)
        status, body = self.call("/api/settings", {"host": "127.0.0.1:8200", "origin": "http://127.0.0.1:8200"})
        self.assertEqual(status, 200)
        self.assertNotIn("token", body["settings"]["tg"])


if __name__ == "__main__":
    unittest.main()


class JournalTest(Base):
    def read(self):
        with open(journal.path_for(store.data_dir()), encoding="utf-8") as f:
            return f.read().splitlines()

    def test_events_and_watch_transitions_land_in_the_file(self):
        store.add_event("alert", "первая строка\nвторая строка")
        store.watch_log_add("rt.singbox", "router", "sing-box", "bad", "не запущен")
        lines = self.read()
        self.assertEqual(len(lines), 2)                                 # one record — one line
        self.assertIn("СОБЫТИЕ", lines[0])
        self.assertIn("первая строка / вторая строка", lines[0])
        self.assertIn("ДОЗОР", lines[1])
        self.assertIn("sing-box: не запущен", lines[1])
        self.assertRegex(lines[0], r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d \| ")
        self.assertEqual(journal.tail(store.data_dir(), 1), lines[-1:])

    def test_timing_line(self):
        dns = watch.C("net.dns", "internet", "DNS", "ok", "x", 40)
        dns["dns"] = (40, 2)
        checks = [watch.C("net.gw", "internet", "Отклик роутера", "ok", "2 мс", 2),
                  watch.C("net.direct", "internet", "Интернет напрямую", "ok", "x", 23), dns,
                  watch.C("net.via.a", "internet", "Telegram через маршрутизацию", "ok", "x", 180),
                  watch.C("net.via.b", "internet", "YouTube через маршрутизацию", "bad", "не открывается: таймаут")]
        line = watch.timing_line(checks, 3, 12.5)
        for part in ("круг 3 за 12.5 с", "роутер 2 мс", "напрямую 23 мс", "DNS новое имя 40 мс, известное 2 мс",
                     "Telegram 180 мс", "YouTube — не открывается: таймаут", "в порядке 4, предупреждений 0, сбоев 1"):
            self.assertIn(part, line)

    def test_write_never_raises(self):
        self.assertFalse(journal.write(os.path.join(self.tmp.name, "t.db"), "СОБЫТИЕ", "x"))   # a file where a folder is expected


class IncidentTest(WatchTest):
    def chk(self, status, detail="x"):
        return [watch.C("rt.singbox", "router", "sing-box", status, detail)]

    def test_found_closed_and_opened_again(self):
        t = time.time() - 4000
        watch.apply(self.chk("bad"), t); watch.apply(self.chk("bad"), t + 300)
        self.assertIn("🕒 обнаружено", self.sent[-1] if self.sent else store.recent_events(1)[0]["text"])
        ev = watch.apply(self.chk("ok"), t + 900)
        self.assertIn("закрыто", ev[0][2]); self.assertIn("была открыта с", ev[0][2])
        watch.apply(self.chk("bad"), t + 1500)
        ev = watch.apply(self.chk("bad"), t + 1800)
        self.assertIn("открыта снова", ev[0][2]); self.assertIn("2-й раз за сутки", ev[0][2])
        inc = [i for i in watch.incidents(24) if i["key"] == "rt.singbox"][0]
        self.assertTrue(inc["open"]); self.assertEqual(inc["times"], 2)
        self.assertIsNone(inc["episodes"][0]["closed"])                 # newest first: the open one
        self.assertIsNotNone(inc["episodes"][1]["closed"])
        watch.apply(self.chk("ok"), t + 2400)
        inc = [i for i in watch.incidents(24) if i["key"] == "rt.singbox"][0]
        self.assertFalse(inc["open"])

    def test_ignored_check_leaves_at_once(self):
        watch.apply([watch.C("rt.ttyd", "router", "Терминал в браузере (ttyd)", "warn", "включён")])
        settings.update({"watch": {"ignore": "ttyd"}})
        with mock.patch.object(watch, "internet_checks", return_value=[]), mock.patch.object(watch, "router_checks", return_value=[]),              mock.patch.object(watch, "routing_checks", return_value=[]),               mock.patch.object(watch, "lan_checks", return_value=[]), mock.patch.object(watch.guard, "pc_checks", return_value=[]),              mock.patch.object(watch.guard, "wifi_checks", return_value=[]):
            watch.run_once()
        self.assertIsNone(store.watch_get("rt.ttyd"))

    def test_node_removed_from_routing_is_retired_at_once(self):
        gone = [watch.C("route.sec.ZZ9", "routing", "Секция ZZ9", "bad", "живых путей 0 из 4", 0)]
        watch.apply(gone); watch.apply(gone)                               # alerted, open
        now = [watch.C("route.sec.ZZ1", "routing", "Секция ZZ1", "ok", "живых путей 4 из 4", 4)]
        watch.apply(now)
        keys = watch.retired(now, {"route.sec.ZZ1"}, time.time())
        self.assertEqual(keys, ["route.sec.ZZ9"])
        store.watch_drop(keys)
        inc = [i for i in watch.incidents(24) if i["key"] == "route.sec.ZZ9"][0]
        self.assertFalse(inc["open"])
        self.assertIn("больше нет", inc["episodes"][0]["detail"] + str(store.watch_log_key("route.sec.ZZ9", 0)[-1]["detail"]))
        # the router did not answer this round: nothing may be retired
        self.assertEqual(watch.retired([], set(), time.time()), [])

    def test_retiring_in_other_groups(self):
        old = [watch.C("rt.awg.awg_old", "router", "Туннель awg_old", "bad", "нет рукопожатия"),
               watch.C("rt.lansec", "router", "Отчёт", "warn", "x"),
               watch.C("wifi.Old.enc", "wifi", "Шифрование Old", "warn", "WPA"),
               watch.C("pc.firewall", "pc", "Брандмауэр", "ok", "")]
        watch.apply(old); watch.apply(old)
        # the router is unreachable: its only fresh check is «не отвечает» — nothing of the router is retired
        down = [watch.C("rt.reach", "router", "Роутер по SSH", "bad", "не отвечает"),
                watch.C("wifi.own", "wifi", "Своя Wi‑Fi сеть", "unknown", "эфир не читается")]
        self.assertEqual(watch.retired(down, {c["key"] for c in down}, time.time()), [])
        # it answers: the removed tunnel goes, the hourly report stays; the Wi-Fi name removed from settings goes
        up = [watch.C("rt.reach", "router", "Роутер по SSH", "ok", ""),
              watch.C("wifi.New.enc", "wifi", "Шифрование New", "ok", "WPA3")]
        self.assertEqual(sorted(watch.retired(up, {c["key"] for c in up}, time.time())), ["rt.awg.awg_old", "wifi.Old.enc"])

    def test_episodes(self):
        rows = [{"ts": 1, "status": "warn", "detail": "a"}, {"ts": 2, "status": "bad", "detail": "b"},
                {"ts": 5, "status": "ok", "detail": ""}, {"ts": 9, "status": "bad", "detail": "c"}]
        eps = watch.episodes(rows)
        self.assertEqual([(e["opened"], e["closed"], e["status"]) for e in eps], [(1, 5, "bad"), (9, None, "bad")])


class TrafficTest(Base):
    LIVE = ('{"connections":[{"id":"a","upload":100,"download":1000,"chains":["node-a_203.0.113.7","General__section__auto","General__section"],'
            '"metadata":{"sourceIP":"192.168.1.20","host":"Example.com","destinationIP":"1.2.3.4"}},'
            '{"id":"b","upload":5,"download":7,"chains":["direct"],"metadata":{"sourceIP":"192.168.1.20","host":"","destinationIP":"5.6.7.8"}}]}')

    def test_live_connections_fold_into_daily_totals_without_node_addresses(self):
        conns = traffic.parse_live(self.LIVE)
        self.assertEqual([(c["host"], c["route"]) for c in conns], [("example.com", "General"), ("5.6.7.8", traffic.DIRECT)])
        self.assertNotIn("203.0.113.7", conns[0]["node"])
        traffic._seen.clear()
        traffic.fold(conns)
        conns[0]["up"], conns[0]["down"] = 150, 3000                    # the same connection grew
        traffic.fold(conns)
        rows = {r["host"]: r for r in store.flows_since("2000-01-01")}
        self.assertEqual((rows["example.com"]["up"], rows["example.com"]["down"], rows["example.com"]["conns"]), (150, 3000, 1))
        self.assertEqual(rows["5.6.7.8"]["down"], 7)

    def test_urllogger_dates_sort(self):
        self.assertEqual(traffic._iso("01.02.2026 14:23:00"), "2026-02-01 14:23:00")
        self.assertEqual(traffic._iso("2026-02-01 14:23:00"), "2026-02-01 14:23:00")

    def test_router_totals_become_daily_growth(self):
        tsv = "192.168.1.20\texample.com\t100\t1000\n192.168.1.20\tother.org\t5\t50\n"
        self.assertEqual(traffic.parse_tsv(tsv)[("192.168.1.20", "example.com")], (100, 1000))
        old = {("a", "x"): (100, 1000)}
        self.assertEqual(traffic.grow(old, {("a", "x"): (150, 1600), ("a", "y"): (7, 9)}),
                         {("a", "x"): (50, 600), ("a", "y"): (7, 9)})
        self.assertEqual(traffic.grow(old, {("a", "x"): (20, 30)}), {("a", "x"): (20, 30)})      # reset: all of it is new
        settings.update({"router": {"enabled": True, "host": "192.168.1.1", "user": "root"}})
        reads = {"devsites": [tsv, "192.168.1.20\texample.com\t300\t5000\n"], "devdirect": ["", ""],
                 "nlbw": ['"ip"\t"c"\t"rx"\t"rp"\t"tx"\t"tp"\n"192.168.1.20"\t1\t10000\t1\t1000\t1\n',
                          '"ip"\t"c"\t"rx"\t"rp"\t"tx"\t"tp"\n"192.168.1.20"\t1\t30000\t1\t2000\t1\n']}
        step = {"i": 0}
        fake = lambda name, timeout=45, max_age=0: {"ok": True, "out": reads.get(name, ["", ""])[step["i"]], "error": None, "ts": 0}
        with mock.patch.object(router, "run", side_effect=fake):
            traffic.poll_counters()                         # baseline
            step["i"] = 1
            traffic.poll_counters()
            rep = traffic.report(1)
        d = [x for x in rep["devices"] if x["ip"] == "192.168.1.20"][0]
        self.assertEqual((d["proxy_down"], d["proxy_up"]), (4000, 200))
        self.assertEqual((d["direct_down"], d["direct_up"]), (16000, 800))  # all (20000/1000) minus proxy
        self.assertEqual((rep["top"][0]["host"], rep["top"][0]["bytes"]), ("example.com", 4200))
        with mock.patch.object(router, "run", side_effect=fake):
            alltime = traffic.report(0)                     # the router's running totals as they are now
        d = [x for x in alltime["devices"] if x["ip"] == "192.168.1.20"][0]
        self.assertEqual((d["proxy_down"], d["proxy_up"]), (5000, 300))
        self.assertFalse(d["direct_known"])

    def test_broken_nlbw_is_not_counted(self):
        self.assertTrue(traffic.sane({("a", ""): (10, 100)}, (20, 200)))
        self.assertFalse(traffic.sane({("a", ""): (10, 400 << 30)}, (20, 200)))
        self.assertTrue(traffic.sane({("a", ""): (10, 400 << 30)}, None))          # no yardstick — nothing to judge

    def test_section_traffic_drops_node_addresses(self):
        out = ('{"since":"2026-11-01","total":{"up":5,"down":9},"sections":{"General__section":{"up":3,"down":7,'
               '"nodes":{"node-a_203.0.113.7-2":10,"General__section__auto":10},'
               '"hosts":{"example.com":3,"203.0.113.9":2}}}}')
        settings.update({"router": {"enabled": True, "host": "192.168.1.1", "user": "root"}})
        with mock.patch.object(router, "run", return_value={"ok": True, "out": out, "error": None, "ts": 0}):
            s = router.section_traffic()
        self.assertEqual(s["sections"][0]["name"], "General")
        self.assertEqual([n["name"] for n in s["sections"][0]["nodes"]], ["node-a"])
        self.assertEqual([(h["host"], h["bytes"]) for h in s["sections"][0]["hosts"]], [("example.com", 3)])
        self.assertNotIn("203.0.113", json.dumps(s))

    def test_nlbw(self):
        text = '"ip"\t"conns"\t"rx_bytes"\t"rx_pkts"\t"tx_bytes"\t"tx_pkts"\n"192.168.1.20"\t5\t1000\t3\t200\t2\n'
        self.assertEqual(traffic.parse_nlbw(text), {"192.168.1.20": (1000, 200)})

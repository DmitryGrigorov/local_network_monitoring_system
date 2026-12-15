"""Night watch: the state machine (two failures in a row → one alert, one «восстановилось»), the
collectors on canned router / socket answers, incidents, the round itself. Nothing here opens a
socket, runs SSH or sends to Telegram: all of that is replaced.
python -m unittest discover -s tests"""
import gc
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from backend import classify, guard, lan, notify, router, settings, store, watch  # noqa: E402

MAC_A, MAC_B = "02:00:00:00:00:01", "02:00:00:00:00:02"
NET = "gw:02:00:00:00:00:fe"
ROUTER_ON = {"router": {"enabled": True, "host": "192.168.50.1", "user": "root"}}
STATE0 = {"running": False, "last_start": None, "last_end": None, "round": 0, "took": 0.0,
          "last_summary_day": None, "started": 0.0}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.p = mock.patch.object(store, "_DB_PATH", os.path.join(self.tmp.name, "t.db"))
        self.p.start()
        store.init()
        self.sent = []
        self.ps = mock.patch.object(notify, "send", side_effect=lambda t: self.sent.append(t) or True)
        self.ps.start()
        self.pst = mock.patch.dict(watch._state, STATE0, clear=True)
        self.pst.start()

    def tearDown(self):
        self.pst.stop()
        self.ps.stop()
        self.p.stop()
        gc.collect()                      # sqlite handles are closed by the collector; Windows won't delete an open file
        self.tmp.cleanup()

    def chk(self, status, detail="x", key="rt.singbox", grp="router", title="sing-box", value=None):
        return [watch.C(key, grp, title, status, detail, value)]

    def log(self):
        return [(e["key"], e["status"]) for e in reversed(store.watch_log_since(0))]


def by_key(checks):
    return {c["key"]: c for c in checks}


class HelpersTest(unittest.TestCase):
    def test_check_record(self):
        self.assertEqual(watch.C("k", "pc", "T", "ok", "d"),
                         {"key": "k", "grp": "pc", "title": "T", "status": "ok", "detail": "d", "value": None})
        self.assertEqual(watch.C("k", "pc", "T", "ok", "d", 5)["value"], 5)

    def test_percent(self):
        self.assertEqual([watch._pct(v) for v in ("85%", "7", 12, None, "n/a", "")], [85, 7, 12, None, None, None])

    def test_duration_units(self):
        self.assertEqual([watch._dur(s) for s in (0, 89, 100, 5399, 5400, 172799, 172800, 10 * 86400)],
                         ["0 с", "89 с", "2 мин", "90 мин", "1.5 ч", "48.0 ч", "2 дн", "10 дн"])
        self.assertEqual(watch._dur(59.9), "59 с")

    def test_milliseconds(self):
        self.assertEqual([watch._ms(v) for v in (None, -1, 0, 37)], ["нет ответа", "дольше 6 с", "0 мс", "37 мс"])

    def test_clock_time_gets_a_date_when_not_today(self):
        now = time.mktime((2026, 3, 10, 15, 0, 0, 0, 0, -1))
        self.assertEqual(watch._hm(now - 3600, now), "14:00")
        self.assertEqual(watch._hm(now - 2 * 86400, now), "08.03 15:00")

    def test_ignored_matches_title_or_key_case_insensitively(self):
        c = watch.C("route.sec.Alpha", "routing", "Секция Alpha", "bad", "")
        self.assertTrue(watch._ignored(c, ["alpha"]))
        self.assertTrue(watch._ignored(c, ["route.sec"]))
        self.assertFalse(watch._ignored(c, ["youtube"]))
        self.assertFalse(watch._ignored(c, []))
        self.assertFalse(watch._ignored(c, [""]))                      # an empty pattern must not hide everything

    def test_wrap_adds_the_fix_only_to_problems(self):
        items = [{"key": "pc.a", "title": "A", "status": "bad", "detail": "выключен", "fix": "включить"},
                 {"key": "pc.b", "title": "B", "status": "ok", "detail": "включён", "fix": "включить"},
                 {"key": "pc.c", "title": "C", "status": "warn", "detail": "старое", "fix": None}]
        out = watch._wrap(items, "pc")
        self.assertEqual([c["detail"] for c in out], ["выключен → включить", "включён", "старое"])
        self.assertEqual({c["grp"] for c in out}, {"pc"})

    def test_episodes_edge_cases(self):
        self.assertEqual(watch.episodes([]), [])
        self.assertEqual(watch.episodes([{"ts": 1, "status": "ok", "detail": ""}]), [])     # closed something older
        eps = watch.episodes([{"ts": 1, "status": "bad", "detail": "a"}, {"ts": 2, "status": "ok", "detail": ""},
                              {"ts": 3, "status": "ok", "detail": ""}, {"ts": 4, "status": "warn", "detail": "b"},
                              {"ts": 5, "status": "bad", "detail": "c"}])
        self.assertEqual(eps, [{"opened": 1, "closed": 2, "status": "bad", "detail": "a"},
                               {"opened": 4, "closed": None, "status": "bad", "detail": "c"}])


class PatternsTest(Base):
    def test_default_ignore_list(self):
        self.assertEqual(watch._patterns(), [])

    def test_patterns_are_trimmed_lowercased_and_empty_ones_dropped(self):
        settings.update({"watch": {"ignore": " TTYD ,, Секция X ,"}})
        self.assertEqual(watch._patterns(), ["ttyd", "секция x"])
        settings.update({"watch": {"ignore": ""}})
        self.assertEqual(watch._patterns(), [])


class ApplyTest(Base):
    def test_first_ok_is_stored_quietly(self):
        self.assertEqual(watch.apply(self.chk("ok", "работает", value=3)), [])
        w = store.watch_get("rt.singbox")
        self.assertEqual((w["status"], w["detail"], w["fails"], w["alerted"], w["value"]), ("ok", "работает", 0, 0, 3))
        self.assertEqual((self.sent, self.log()), ([], []))

    def test_one_failure_is_counted_but_not_reported(self):
        watch.apply(self.chk("bad"))
        w = store.watch_get("rt.singbox")
        self.assertEqual((w["status"], w["fails"], w["alerted"]), ("bad", 1, 0))
        self.assertEqual((self.sent, self.log()), ([], []))

    def test_second_failure_in_a_row_raises_one_alert(self):
        t = time.time() - 600
        watch.apply(self.chk("bad", "не запущен"), t)
        (ev,) = watch.apply(self.chk("bad", "не запущен"), t + 300)
        self.assertEqual(ev[0], "bad")
        self.assertIn("🔴 sing-box: не запущен", ev[2])
        self.assertIn("🕒 обнаружено " + watch._hm(t, t + 300), ev[2])          # found when it first failed
        w = store.watch_get("rt.singbox")
        self.assertEqual((w["fails"], w["alerted"], w["since"]), (2, 1, t))
        self.assertEqual(self.log(), [("rt.singbox", "bad")])
        self.assertEqual(len(self.sent), 1)
        self.assertIn("не запущен", self.sent[0])

    def test_warning_uses_its_own_icon(self):
        watch.apply(self.chk("warn", "мало памяти"))
        (ev,) = watch.apply(self.chk("warn", "мало памяти"))
        self.assertTrue(ev[2].startswith("⚠ sing-box: мало памяти"))

    def test_recovery_line_has_the_duration_and_both_times(self):
        t = time.time() - 7200
        watch.apply(self.chk("bad"), t)
        watch.apply(self.chk("bad"), t + 300)
        (ev,) = watch.apply(self.chk("ok", "работает"), t + 1800)
        self.assertEqual(ev[0], "ok")
        self.assertIn("✅ sing-box: восстановилось через 30 мин — работает", ev[2])
        self.assertIn("🕒 закрыто " + watch._hm(t + 1800, t + 1800), ev[2])
        self.assertIn("была открыта с " + watch._hm(t, t + 1800), ev[2])
        self.assertEqual(self.log(), [("rt.singbox", "bad"), ("rt.singbox", "ok")])
        self.assertEqual(store.watch_log_since(0)[0]["detail"], "восстановилось через 30 мин")
        w = store.watch_get("rt.singbox")
        self.assertEqual((w["status"], w["fails"], w["alerted"], w["since"]), ("ok", 0, 0, t + 1800))
        self.assertIn("восстановилось", self.sent[-1])
        self.assertTrue(self.sent[-1].startswith("🛡"))

    def test_recovery_is_reported_once(self):
        for st in ("bad", "bad", "ok"):
            watch.apply(self.chk(st))
        self.assertEqual(watch.apply(self.chk("ok")), [])
        self.assertEqual(len(self.sent), 2)

    def test_ok_after_an_unreported_failure_says_nothing(self):
        watch.apply(self.chk("bad"))
        self.assertEqual(watch.apply(self.chk("ok")), [])
        self.assertEqual((self.sent, self.log()), ([], []))

    def test_failures_must_be_in_a_row(self):
        for st in ("bad", "ok", "bad"):
            self.assertEqual(watch.apply(self.chk(st)), [])
        self.assertEqual(store.watch_get("rt.singbox")["fails"], 1)
        self.assertEqual(len(watch.apply(self.chk("bad"))), 1)

    def test_ok_streak_keeps_its_start(self):
        t = time.time() - 1000
        watch.apply(self.chk("ok"), t)
        watch.apply(self.chk("ok"), t + 300)
        self.assertEqual(store.watch_get("rt.singbox")["since"], t)

    def test_unknown_first_is_stored_as_unknown(self):
        self.assertEqual(watch.apply(self.chk("unknown", "не измерить")), [])
        w = store.watch_get("rt.singbox")
        self.assertEqual((w["status"], w["detail"], w["fails"]), ("unknown", "не измерить", 0))

    def test_unknown_between_failures_neither_resets_nor_counts(self):
        watch.apply(self.chk("bad"))
        self.assertEqual(watch.apply(self.chk("unknown")), [])
        w = store.watch_get("rt.singbox")
        self.assertEqual((w["status"], w["fails"]), ("bad", 1))
        self.assertEqual(len(watch.apply(self.chk("bad"))), 1)                  # the second real failure

    def test_unknown_does_not_close_an_open_problem(self):
        watch.apply(self.chk("bad"))
        watch.apply(self.chk("bad"))
        watch.apply(self.chk("unknown"))
        w = store.watch_get("rt.singbox")
        self.assertEqual((w["status"], w["alerted"]), ("bad", 1))
        self.assertEqual(len(self.sent), 1)

    def test_failure_after_unknown_starts_counting_from_now(self):
        t = time.time() - 900
        watch.apply(self.chk("unknown"), t)
        watch.apply(self.chk("bad"), t + 300)
        w = store.watch_get("rt.singbox")
        self.assertEqual((w["fails"], w["since"]), (1, t + 300))

    def test_warn_then_bad_is_reported_as_worse(self):
        watch.apply(self.chk("warn"))
        watch.apply(self.chk("warn"))
        (ev,) = watch.apply(self.chk("bad", "совсем плохо"))
        self.assertIn("🔴", ev[2])
        self.assertIn("⬆ стало хуже", ev[2])
        self.assertEqual(self.log(), [("rt.singbox", "warn"), ("rt.singbox", "bad")])
        self.assertEqual(watch.apply(self.chk("bad", "совсем плохо")), [])     # and only once

    def test_bad_easing_to_warn_is_silent_and_stays_open(self):
        watch.apply(self.chk("bad"))
        watch.apply(self.chk("bad"))
        self.assertEqual(watch.apply(self.chk("warn")), [])
        w = store.watch_get("rt.singbox")
        self.assertEqual((w["status"], w["alerted"]), ("warn", 1))

    def test_multiline_detail_goes_under_the_title(self):
        detail = "2 предупреждения:\n• первое\n• второе"
        watch.apply(self.chk("warn", detail))
        (ev,) = watch.apply(self.chk("warn", detail))
        self.assertTrue(ev[2].startswith("⚠ sing-box\n2 предупреждения:\n• первое"))
        (ev,) = watch.apply(self.chk("ok", "всё\nспокойно"))
        self.assertIn("восстановилось через 0 с\nвсё\nспокойно", ev[2])

    def test_checks_are_tracked_independently(self):
        a = self.chk("bad", key="rt.a", title="A")
        b = self.chk("ok", key="rt.b", title="B")
        watch.apply(a + b)
        ev = watch.apply(a + b)
        self.assertEqual([e[1]["key"] for e in ev], ["rt.a"])
        self.assertEqual(store.watch_get("rt.b")["status"], "ok")

    def test_device_group_is_logged_but_not_sent(self):
        c = self.chk("bad", "TV-B: 5555 ADB", key="lan.ports", grp="lan", title="Опасные открытые порты")
        watch.apply(c)
        ev = watch.apply(c)
        self.assertEqual(len(ev), 1)
        self.assertEqual(self.log(), [("lan.ports", "bad")])
        self.assertEqual(self.sent, [])
        self.assertEqual(store.recent_events(), [])                             # the scanner raises its own alert

    def test_rule_off_silences_recovery_too(self):
        settings.update({"rules": {"router": False}})
        for st in ("bad", "bad", "ok"):
            watch.apply(self.chk(st))
        self.assertEqual(self.sent, [])
        self.assertEqual(store.recent_events(), [])
        self.assertEqual(self.log(), [("rt.singbox", "bad"), ("rt.singbox", "ok")])

    def test_group_maps_to_its_alert_rule(self):
        settings.update({"rules": {"routing": False}})
        r = self.chk("bad", key="route.paths", grp="routing", title="Пути")
        i = self.chk("bad", key="net.direct", grp="internet", title="Интернет")
        watch.apply(r + i)
        watch.apply(r + i)
        self.assertEqual(len(self.sent), 1)
        self.assertIn("Интернет", self.sent[0])

    def test_reopened_problem_says_which_time_today(self):
        t = time.time() - 4000
        for dt, st in ((0, "bad"), (300, "bad"), (600, "ok"), (900, "bad")):
            watch.apply(self.chk(st), t + dt)
        (ev,) = watch.apply(self.chk("bad"), t + 1200)
        self.assertIn("🔁 открыта снова " + watch._hm(t + 900, t + 1200), ev[2])
        self.assertIn("2-й раз за сутки", ev[2])
        # the closing time comes from the log, which is stamped with the real clock, not with `now`
        self.assertRegex(ev[2], r"прошлый раз закрыта в \d\d:\d\d$")


class InternetChecksTest(Base):
    def run_checks(self, gw="192.168.50.1", gw_ms=2, direct=(20, 35), dns=(40, 3), tls=None):
        tls = tls or {}

        def tcp(host, port, timeout=5):
            return dict(watch.DIRECT).get(host) and direct[[h for h, _p in watch.DIRECT].index(host)]

        def dnsq(name, timeout=6):
            return dns[1] if name == "ya.ru" else dns[0]
        with mock.patch.object(lan, "current_network", return_value={"gateway": gw} if gw else None), \
                mock.patch.object(watch, "gateway_ms", return_value=gw_ms), \
                mock.patch.object(watch, "_tcp", side_effect=tcp), \
                mock.patch.object(watch, "_dns", side_effect=dnsq), \
                mock.patch.object(watch, "_tls", side_effect=lambda h, timeout=7: tls.get(h, (150, None))):
            return by_key(watch.internet_checks())

    def all_dead(self, err="таймаут"):
        return {h: (None, err) for h, _n in watch.ROUTED}

    def test_everything_works(self):
        c = self.run_checks()
        self.assertEqual({k: v["status"] for k, v in c.items()}.get("net.gw"), "ok")
        self.assertTrue(all(v["status"] == "ok" for v in c.values()))
        self.assertEqual((c["net.gw"]["value"], c["net.direct"]["value"], c["net.dns"]["value"]), (2, 20, 40))
        self.assertEqual(c["net.dns"]["dns"], (40, 3))
        self.assertEqual(c["net.bypass"]["detail"], "открывается 4 из 4")
        self.assertEqual(len([k for k in c if k.startswith("net.via.")]), len(watch.ROUTED))
        self.assertEqual({v["grp"] for v in c.values()}, {"internet"})

    def test_no_network_no_gateway_check(self):
        self.assertNotIn("net.gw", self.run_checks(gw=None))

    def test_silent_gateway_is_unknown_not_an_alarm(self):
        c = self.run_checks(gw_ms=None)
        self.assertEqual((c["net.gw"]["status"], c["net.gw"]["value"]), ("unknown", None))

    def test_direct_takes_the_fastest_site(self):
        self.assertEqual(self.run_checks(direct=(None, 35))["net.direct"]["value"], 35)

    def test_no_direct_site_answers(self):
        c = self.run_checks(direct=(None, None))
        self.assertEqual(c["net.direct"]["status"], "bad")

    def test_dns_does_not_resolve(self):
        c = self.run_checks(dns=(None, None))
        self.assertEqual((c["net.dns"]["status"], c["net.dns"]["detail"]), ("bad", "имена не разрешаются"))

    def test_dns_slow_or_hanging_is_a_warning(self):
        self.assertEqual(self.run_checks(dns=(3500, 3))["net.dns"]["status"], "warn")
        hang = self.run_checks(dns=(-1, 3))["net.dns"]
        self.assertEqual((hang["status"], hang["value"]), ("warn", -1))
        self.assertEqual(self.run_checks(dns=(3000, 3))["net.dns"]["status"], "ok")     # exactly 3 s is still fine

    def test_new_name_failing_alone_is_not_an_alarm(self):
        c = self.run_checks(dns=(None, 3))["net.dns"]
        self.assertEqual(c["status"], "ok")
        self.assertIn("новое имя — — мс", c["detail"])

    def test_one_routed_service_down(self):
        c = self.run_checks(tls={"www.youtube.com": (None, "соединение сброшено")})
        self.assertEqual(c["net.via.www.youtube.com"]["status"], "bad")
        self.assertEqual(c["net.via.www.youtube.com"]["detail"], "не открывается: соединение сброшено")
        self.assertEqual((c["net.bypass"]["status"], c["net.bypass"]["detail"]), ("ok", "открывается 3 из 4"))

    def test_all_routed_down_with_live_internet_means_routing_is_broken(self):
        c = self.run_checks(tls=self.all_dead())
        self.assertEqual(c["net.bypass"]["status"], "bad")

    def test_all_routed_down_without_a_gateway_reading(self):
        c = self.run_checks(gw=None, tls=self.all_dead())                       # then the first check is «напрямую»
        self.assertEqual(c["net.bypass"]["status"], "bad")

    def test_bypass_alarm_does_not_depend_on_the_gateway_answering_tcp(self):
        # was a bug: «при живом интернете» is judged by out[0], which is «Отклик роутера» when a
        # gateway is known, not «Интернет напрямую». A router that keeps 53/80/443 closed («not an alarm»)
        # makes out[0] «unknown», and a dead bypass is then reported as «ok: открывается 0 из 4».
        c = self.run_checks(gw_ms=None, direct=(20, 35), tls=self.all_dead())
        self.assertEqual(c["net.direct"]["status"], "ok")
        self.assertEqual(c["net.bypass"]["status"], "bad")


class GatewayMsTest(unittest.TestCase):
    def test_first_port_that_answers(self):
        with mock.patch.object(watch, "_tcp", side_effect=[None, 4]) as tcp:
            self.assertEqual(watch.gateway_ms("192.168.50.1"), 4)
        self.assertEqual([c.args[1] for c in tcp.call_args_list], [53, 80])

    def test_nothing_answers(self):
        with mock.patch.object(watch, "_tcp", return_value=None) as tcp:
            self.assertIsNone(watch.gateway_ms("192.168.50.1"))
        self.assertEqual(tcp.call_count, 3)


class ProbesTest(unittest.TestCase):
    """The socket-level probes on a fake socket module call: what each failure is called."""

    def test_tcp_ok_and_refused(self):
        with mock.patch.object(watch.socket, "create_connection", return_value=mock.MagicMock()):
            self.assertIsInstance(watch._tcp("192.168.50.1", 80), int)
        with mock.patch.object(watch.socket, "create_connection", side_effect=ConnectionRefusedError()):
            self.assertIsNone(watch._tcp("192.168.50.1", 80))

    def test_tls_failures_are_named(self):
        import socket
        import ssl
        cases = [(ssl.SSLCertVerificationError("bad cert"), "подменён сертификат"), (socket.timeout(), "таймаут"),
                 (ConnectionResetError(), "соединение сброшено"), (socket.gaierror(), "имя не разрешилось (DNS)"),
                 (ConnectionRefusedError(), "ConnectionRefusedError")]
        for exc, text in cases:
            with mock.patch.object(watch.socket, "create_connection", side_effect=exc):
                self.assertEqual(watch._tls("tracker.example"), (None, text))

    def test_tls_ok(self):
        ctx = mock.MagicMock()
        with mock.patch.object(watch.socket, "create_connection", return_value=mock.MagicMock()), \
                mock.patch.object(watch.ssl, "create_default_context", return_value=ctx):
            ms, err = watch._tls("example.com")
        self.assertIsNone(err)
        self.assertIsInstance(ms, int)
        self.assertEqual(ctx.wrap_socket.call_args.kwargs["server_hostname"], "example.com")

    def test_dns_resolved_failed_and_hanging(self):
        with mock.patch.object(watch.socket, "getaddrinfo", return_value=[]):
            self.assertIsInstance(watch._dns("example.com"), int)
        with mock.patch.object(watch.socket, "getaddrinfo", side_effect=OSError()):
            self.assertIsNone(watch._dns("example.com"))
        release = __import__("threading").Event()
        with mock.patch.object(watch.socket, "getaddrinfo", side_effect=lambda *a: release.wait(5)):
            self.assertEqual(watch._dns("example.com", timeout=0.05), -1)
            release.set()


HEALTH = {"ok": True, "ts": 0, "up": "86400", "sb": "1", "nft": "3", "dup": "0", "dns": "1", "wan": "1", "mem": "120",
          "oom": "0", "disk": "40%", "tmp": "10%", "load": "0.50", "cron": "1", "ttyd": "0", "zberr": "0",
          "cfgkb": "300", "sections": "7", "baks": "5", "awg": "awg_a:30 awg_b:-1"}


class RouterChecksTest(Base):
    def run_checks(self, health=None, round_no=1, ping="192.168.50.1", lansec=None, beacons=None, **over):
        h = dict(HEALTH, **over) if health is None else health
        self.lansec = mock.Mock(return_value=lansec or {"ok": False, "error": "нет ответа"})
        self.beacons = mock.Mock(return_value=beacons or {"ok": False})
        with mock.patch.object(router, "target", return_value=("root", "192.168.50.1", None)), \
                mock.patch.object(router, "health", return_value=h), \
                mock.patch.object(lan, "_ping", return_value=ping), \
                mock.patch.object(router, "lansec", self.lansec), mock.patch.object(router, "beacons", self.beacons), \
                mock.patch.object(router, "lansec_lines", return_value=(["⚠ заголовок", "• деталь"], 1)), \
                mock.patch.object(router, "trace", return_value={}), \
                mock.patch.object(router, "beacon_lines", return_value=["tracker.example — раз в 1 мин"]):
            return by_key(watch.router_checks(round_no))

    def test_router_switched_off_in_settings(self):
        with mock.patch.object(router, "health") as health:
            self.assertEqual(watch.router_checks(0), [])
            health.assert_not_called()

    def test_bad_address_is_unknown(self):
        settings.update(ROUTER_ON)
        with mock.patch.object(router, "target", return_value=(None, None, "адрес роутера не задан")), \
                mock.patch.object(router, "health") as health:
            (c,) = watch.router_checks(0)
            health.assert_not_called()
        self.assertEqual((c["key"], c["status"], c["detail"]), ("rt.reach", "unknown", "адрес роутера не задан"))

    def test_ssh_fails_but_ping_answers(self):
        settings.update(ROUTER_ON)
        c = self.run_checks(health={"ok": False, "error": "вход по ключу не настроен"})
        self.assertEqual(list(c), ["rt.reach"])
        self.assertEqual(c["rt.reach"]["status"], "warn")
        self.assertIn("ping есть, но вход по ключу не настроен", c["rt.reach"]["detail"])

    def test_router_does_not_answer_at_all(self):
        settings.update(ROUTER_ON)
        c = self.run_checks(health={"ok": False, "error": "таймаут"}, ping=None)
        self.assertEqual(c["rt.reach"]["status"], "bad")
        self.assertIn("даже на ping", c["rt.reach"]["detail"])

    def test_healthy_router(self):
        settings.update(ROUTER_ON)
        c = self.run_checks()
        bad = {k: v["status"] for k, v in c.items() if v["status"] != "ok"}
        self.assertEqual(bad, {"rt.awg.awg_b": "warn"})                         # the tunnel without a handshake
        self.assertEqual(c["rt.reach"]["value"], 86400.0)
        self.assertIn("работает 24.0 ч", c["rt.reach"]["detail"])
        self.assertEqual((c["rt.mem"]["value"], c["rt.disk"]["value"], c["rt.tmp"]["value"], c["rt.load"]["value"]),
                         (120, 40, 10, 0.5))
        self.assertEqual(c["rt.awg.awg_a"]["detail"], "рукопожатие 30 с назад")
        self.assertEqual(c["rt.awg.awg_b"]["detail"], "рукопожатия ещё не было")
        self.assertIn("300 КБ, включено секций 7", c["rt.cfg"]["detail"])
        self.assertNotIn("rt.lansec", c)                                        # not the hourly round

    def test_each_broken_service_has_its_own_check(self):
        settings.update(ROUTER_ON)
        c = self.run_checks(sb="0", nft="0", dup="3", dns="0", wan="0", cron="0", ttyd="1")
        st = {k: c[k]["status"] for k in ("rt.singbox", "rt.nft", "rt.dup", "rt.dns", "rt.wan", "rt.cron", "rt.ttyd")}
        self.assertEqual(st, {"rt.singbox": "bad", "rt.nft": "bad", "rt.dup": "bad", "rt.dns": "bad", "rt.wan": "bad",
                              "rt.cron": "warn", "rt.ttyd": "warn"})
        self.assertIn("×3", c["rt.dup"]["detail"])

    def test_resource_thresholds(self):
        settings.update(ROUTER_ON)
        c = self.run_checks(mem="39", disk="85%", tmp="84%", load="4.0", cfgkb="900", baks="41", awg="awg_a:301")
        st = {k: c[k]["status"] for k in ("rt.mem", "rt.disk", "rt.tmp", "rt.load", "rt.cfg", "rt.baks", "rt.awg.awg_a")}
        self.assertEqual(st, {"rt.mem": "warn", "rt.disk": "warn", "rt.tmp": "ok", "rt.load": "warn", "rt.cfg": "warn",
                              "rt.baks": "warn", "rt.awg.awg_a": "warn"})
        c = self.run_checks(mem="40", load="3.99", cfgkb="899", baks="40", awg="awg_a:300")
        self.assertTrue(all(c[k]["status"] == "ok" for k in ("rt.mem", "rt.load", "rt.cfg", "rt.baks", "rt.awg.awg_a")))

    def test_missing_or_odd_fields_do_not_break_the_round(self):
        settings.update(ROUTER_ON)
        c = self.run_checks(health={"ok": True, "ts": 0, "load": "n/a", "disk": "?", "awg": "broken awg_c:x awg_d:5"})
        self.assertEqual(c["rt.mem"]["status"], "ok")                           # 0 = not reported, not «0 МБ свободно»
        self.assertEqual(c["rt.load"]["value"], 0.0)
        self.assertNotIn("rt.disk", c)
        self.assertNotIn("rt.cfg", c)
        self.assertEqual([k for k in c if k.startswith("rt.awg.")], ["rt.awg.awg_d"])

    def test_reboot_is_noticed_by_uptime_going_back(self):
        settings.update(ROUTER_ON)
        watch.apply(list(self.run_checks(up="86400").values()))
        self.sent.clear()
        self.run_checks(up="100")
        self.assertIn(("rt.reboot", "warn"), self.log())
        self.assertEqual(len(self.sent), 1)
        self.assertIn("Роутер перезагрузился (до этого работал 24.0 ч)", self.sent[0])

    def test_uptime_growing_is_not_a_reboot(self):
        settings.update(ROUTER_ON)
        watch.apply(list(self.run_checks(up="86400").values()))
        self.run_checks(up="86700")
        self.run_checks(up="86300")                                             # within the 2-minute tolerance
        self.assertEqual(self.log(), [])

    def test_only_new_oom_and_zeroblock_errors_count(self):
        settings.update(ROUTER_ON)
        first = self.run_checks(oom="4", zberr="100")
        self.assertEqual((first["rt.oom"]["status"], first["rt.zberr"]["status"]), ("ok", "ok"))   # old records
        watch.apply(list(first.values()))
        c = self.run_checks(oom="6", zberr="104")
        self.assertEqual((c["rt.oom"]["status"], c["rt.oom"]["detail"]), ("warn", "новых записей в журнале: 2"))
        self.assertEqual((c["rt.zberr"]["status"], c["rt.zberr"]["detail"]), ("ok", "+4 за интервал (всего 104)"))
        self.assertEqual(self.run_checks(zberr="105")["rt.zberr"]["status"], "warn")

    def test_security_report_runs_on_the_hourly_round_only(self):
        settings.update(ROUTER_ON)                                              # interval 300 s → every 12th round
        for rn in (1, 11, 13):
            self.run_checks(round_no=rn)
            self.lansec.assert_not_called()
        for rn in (0, 12, 24):
            self.run_checks(round_no=rn)
            self.lansec.assert_called_once()

    def test_security_report_states(self):
        settings.update(ROUTER_ON)
        c = self.run_checks(round_no=0, lansec={"ok": True, "sections": []})
        self.assertEqual((c["rt.lansec"]["status"], c["rt.lansec"]["value"]), ("warn", 1))
        self.assertEqual(c["rt.lansec"]["detail"], "⚠ заголовок\n• деталь")
        c = self.run_checks(round_no=0)
        self.assertEqual((c["rt.lansec"]["status"], c["rt.lansec"]["detail"]), ("unknown", "нет ответа"))
        self.assertNotIn("rt.beacons", c)

    def test_beacon_report_states(self):
        settings.update(ROUTER_ON)
        c = self.run_checks(round_no=0, beacons={"ok": True, "foreign": ["tracker.example", "tracker.example"], "blocked_leak": False})
        self.assertEqual((c["rt.beacons"]["status"], c["rt.beacons"]["value"]), ("warn", 1))
        self.assertIn("tracker.example", c["rt.beacons"]["detail"])
        c = self.run_checks(round_no=0, beacons={"ok": True, "foreign": [], "blocked_leak": True})
        self.assertEqual(c["rt.beacons"]["status"], "warn")
        self.assertIn("блок не держит", c["rt.beacons"]["detail"])
        c = self.run_checks(round_no=0, beacons={"ok": True, "foreign": [], "blocked_leak": False})
        self.assertEqual((c["rt.beacons"]["status"], c["rt.beacons"]["value"]), ("ok", 0))


class RoutingChecksTest(Base):
    def routing(self, **kw):
        p = {"ok": True, "paths": 0, "dead": [], "sections": []}
        p.update(kw)
        settings.update(ROUTER_ON)
        with mock.patch.object(router, "routing", return_value=p):
            return by_key(watch.routing_checks())

    def sec(self, alive, total, delay, name="S", now="node-a"):
        return {"name": name, "alive": alive, "total": total, "delay": delay, "now": now}

    def test_router_switched_off(self):
        with mock.patch.object(router, "routing") as called:
            self.assertEqual(watch.routing_checks(), [])
            called.assert_not_called()

    def test_api_unreadable(self):
        c = self.routing(ok=False, error="Clash API не отвечает")
        self.assertEqual((c["route.api"]["status"], c["route.api"]["detail"]), ("unknown", "Clash API не отвечает"))

    def test_share_of_dead_paths(self):
        for dead, want in ((0, "ok"), (1, "ok"), (2, "warn"), (3, "warn"), (4, "bad"), (8, "bad")):
            c = self.routing(paths=8, dead=["x"] * dead)
            self.assertEqual(c["route.paths"]["status"], want, dead)
        self.assertEqual(self.routing(paths=8, dead=["x"] * 3)["route.paths"]["detail"], "живых 5 из 8")
        self.assertNotIn("route.paths", self.routing(paths=0))

    def test_section_states(self):
        c = self.routing(sections=[self.sec(0, 4, 0, "Dead"), self.sec(4, 4, 120, "Fine"), self.sec(4, 4, 1501, "Slow"),
                                self.sec(4, 4, 1500, "Edge"), self.sec(1, 4, 0, "FewLeft"), self.sec(2, 4, 0, "Switching"),
                                self.sec(0, 0, 0, "Empty")])
        st = {k.replace("route.sec.", ""): v["status"] for k, v in c.items()}
        self.assertEqual(st, {"Dead": "bad", "Fine": "ok", "Slow": "warn", "Edge": "ok", "FewLeft": "warn", "Switching": "ok"})
        self.assertEqual(c["route.sec.Fine"]["detail"], "node-a · 120 мс · живых 4/4")
        self.assertEqual(c["route.sec.Slow"]["value"], 1501)


class LanChecksTest(Base):
    def run_checks(self, net_id=NET, guess=None, names=None):
        guess = guess or {"type": "unknown", "icon": "", "label": ""}
        with mock.patch.object(router, "known_names", return_value=names or {}), \
                mock.patch.object(router, "domains_by_ip", return_value={}), \
                mock.patch.object(classify, "device_guess", return_value=guess):
            return by_key(watch.lan_checks(net_id))

    def test_no_network_no_devices(self):
        store.upsert_host(MAC_A, "192.168.50.10", "Phone-A", net_id=NET)
        c = self.run_checks(net_id=None)
        self.assertEqual((c["lan.unknown"]["status"], c["lan.unknown"]["detail"], c["lan.ports"]["status"]), ("ok", "нет", "ok"))

    def test_all_devices_marked_as_own(self):
        store.upsert_host(MAC_A, "192.168.50.10", "Phone-A", net_id=NET)
        store.set_host_meta(MAC_A, trusted=True)
        c = self.run_checks()
        self.assertEqual((c["lan.unknown"]["status"], c["lan.unknown"]["value"]), ("ok", 0))

    def test_unmarked_devices_are_listed_with_the_best_known_name(self):
        store.upsert_host(MAC_A, "192.168.50.10", "host-a", random_mac=True, net_id=NET)
        store.set_host_meta(MAC_A, name="Phone-A")
        store.upsert_host(MAC_B, "192.168.50.11", None, net_id=NET)
        store.upsert_host("02:00:00:00:00:03", "10.99.0.5", "elsewhere", net_id="gw:other")
        c = self.run_checks(names={"192.168.50.11": "TV-B"})["lan.unknown"]
        self.assertEqual((c["status"], c["value"]), ("warn", 2))
        self.assertIn("• Phone-A — 192.168.50.10 · случайный MAC", c["detail"])
        self.assertIn("• TV-B — 192.168.50.11", c["detail"])                    # the router's name for it
        self.assertNotIn("elsewhere", c["detail"])

    def test_nameless_device_and_the_type_guess(self):
        store.upsert_host(MAC_A, "192.168.50.10", None, net_id=NET)
        c = self.run_checks(guess={"type": "tv", "icon": "📺", "label": "телевизор"})["lan.unknown"]
        self.assertEqual(c["detail"], "• без имени — 192.168.50.10 · похоже на 📺 телевизор")

    def test_long_list_is_cut_with_a_count(self):
        for i in range(17):
            store.upsert_host(f"02:00:00:00:01:{i:02x}", f"192.168.50.{100 + i}", f"dev-{i}", net_id=NET)
        c = self.run_checks()["lan.unknown"]
        self.assertEqual(c["value"], 17)
        self.assertEqual(len(c["detail"].splitlines()), 16)
        self.assertTrue(c["detail"].endswith("…и ещё 2"))

    def test_only_high_risk_ports_raise_the_alarm(self):
        store.upsert_host(MAC_A, "192.168.50.10", "TV-B", net_id=NET)
        store.set_host_ports(MAC_A, [{"port": 5555, "service": "ADB", "level": "high", "note": ""},
                                     {"port": 445, "service": "SMB", "level": "medium", "note": ""}])
        c = self.run_checks()["lan.ports"]
        self.assertEqual((c["status"], c["value"], c["detail"]), ("bad", 1, "TV-B: 5555 ADB"))


class TimingLineTest(unittest.TestCase):
    def test_only_the_checks_that_exist_are_mentioned(self):
        line = watch.timing_line([watch.C("pc.firewall", "pc", "Брандмауэр", "ok", "")], 1, 0.3)
        self.assertEqual(line, "круг 1 за 0.3 с · проверок: в порядке 1, предупреждений 0, сбоев 0")

    def test_unmeasured_values(self):
        dns = watch.C("net.dns", "internet", "DNS", "warn", "x", -1)
        dns["dns"] = (-1, None)
        line = watch.timing_line([watch.C("net.gw", "internet", "Отклик роутера", "unknown", "x"), dns], 2, 9.0)
        self.assertIn("роутер нет ответа", line)
        self.assertIn("DNS новое имя дольше 6 с, известное нет ответа", line)
        self.assertIn("предупреждений 1, сбоев 0, не измерено 1", line)


class IncidentsTest(Base):
    def test_nothing_happened(self):
        self.assertEqual(watch.incidents(24), [])

    def test_open_problem_comes_first_then_the_latest_closed(self):
        t = time.time() - 3000
        a, b = self.chk("bad", key="rt.a", title="A"), self.chk("bad", key="rt.b", title="B")
        watch.apply(a + b, t)
        watch.apply(a + b, t + 300)
        watch.apply(self.chk("ok", key="rt.a", title="A"), t + 600)
        inc = watch.incidents(24)
        self.assertEqual([(i["key"], i["open"], i["times"]) for i in inc], [("rt.b", True, 1), ("rt.a", False, 1)])
        self.assertEqual(inc[0]["episodes"][0]["opened"], t)                    # since the first failed probe
        self.assertEqual(inc[1]["status"], "bad")

    def test_problem_older_than_the_period_and_still_open_is_listed(self):
        store.watch_put("rt.old", "router", "Старая беда", "bad", "давно", time.time() - 5 * 86400, 9, True)
        (i,) = watch.incidents(24)
        self.assertEqual((i["key"], i["open"], i["times"], i["status"]), ("rt.old", True, 1, "bad"))
        self.assertIsNone(i["episodes"][0]["closed"])

    def test_unreported_failure_is_not_an_incident(self):
        watch.apply(self.chk("bad"))
        self.assertEqual(watch.incidents(24), [])

    def test_closed_in_the_period_but_opened_before_it(self):
        store.watch_log_add("rt.x", "router", "X", "ok", "восстановилось через 3 дн")
        (i,) = watch.incidents(24)
        self.assertEqual((i["open"], i["times"]), (False, 0))
        self.assertIsNone(i["episodes"][0]["opened"])
        self.assertIsNotNone(i["episodes"][0]["closed"])

    def test_gap_in_the_watch_is_a_note_per_gap(self):
        store.watch_log_add("watch.gap", "pc", "Дозор не работал", "warn", "перерыв 2.0 ч")
        store.watch_log_add("watch.gap", "pc", "Дозор не работал", "warn", "перерыв 30 мин")
        inc = watch.incidents(24)
        self.assertEqual(len(inc), 2)
        self.assertTrue(all(not i["open"] and i["episodes"][0]["note"] for i in inc))

    def test_logged_problem_whose_check_is_gone_is_closed(self):
        watch.apply(self.chk("bad"))
        watch.apply(self.chk("bad"))
        store.watch_drop(["rt.singbox"])
        (i,) = watch.incidents(24)
        self.assertFalse(i["open"])
        self.assertEqual(i["episodes"][0]["closed"], i["episodes"][0]["opened"])


class RunOnceTest(Base):
    def collectors(self, **over):
        """Every collector replaced; over = {name: list of checks | exception}."""
        names = {"internet": (watch, "internet_checks"), "router": (watch, "router_checks"), "routing": (watch, "routing_checks"),
                 "lan": (watch, "lan_checks"), "pc": (guard, "pc_checks"), "wifi": (guard, "wifi_checks")}
        stack = []
        self.mocks = {}
        for name, (mod, attr) in names.items():
            v = over.get(name, [])
            m = mock.patch.object(mod, attr, side_effect=v) if isinstance(v, Exception) else mock.patch.object(mod, attr, return_value=v)
            self.mocks[name] = m.start()
            stack.append(m)
        self.addCleanup(lambda: [m.stop() for m in stack])

    def setUp(self):
        super().setUp()
        settings.update({"watch": {"summary_hour": -1, "ignore": ""}})

    def test_round_counts_and_passes_its_arguments(self):
        self.collectors()
        self.assertEqual(watch.run_once(net_id=NET, own_ssids=["Net-A"], wifi_password="pw"), [])
        self.assertEqual((watch._state["round"], watch._state["running"]), (1, False))
        self.assertIsNotNone(watch._state["last_end"])
        self.mocks["lan"].assert_called_once_with(NET)
        self.mocks["wifi"].assert_called_once_with(["Net-A"], "pw")
        self.mocks["router"].assert_called_once_with(0)
        watch.run_once()
        self.mocks["router"].assert_called_with(1)

    def test_two_rounds_of_failure_raise_the_alert(self):
        self.collectors(internet=[watch.C("net.direct", "internet", "Интернет напрямую", "bad", "не отвечает")])
        self.assertEqual(watch.run_once(), [])
        ev = watch.run_once()
        self.assertEqual([e[0] for e in ev], ["bad"])
        self.assertEqual(len(self.sent), 1)

    def test_failing_collector_is_logged_and_the_rest_still_runs(self):
        self.collectors(router=RuntimeError("boom"), internet=[watch.C("net.direct", "internet", "Интернет", "ok", "20 мс", 20)])
        watch.run_once()
        self.assertIsNotNone(store.watch_get("net.direct"))
        errors = [e["text"] for e in store.recent_events() if e["kind"] == "error"]
        self.assertEqual(errors, ["дозор: RuntimeError: boom"])

    def test_pc_and_wifi_items_get_their_group(self):
        self.collectors(pc=[{"key": "pc.firewall", "title": "Брандмауэр", "status": "ok", "detail": "включён", "fix": None}],
                        wifi=[{"key": "wifi.password", "title": "Пароль", "status": "warn", "detail": "короткий", "fix": "сменить"}])
        watch.run_once()
        self.assertEqual(store.watch_get("pc.firewall")["grp"], "pc")
        w = store.watch_get("wifi.password")
        self.assertEqual((w["grp"], w["detail"]), ("wifi", "короткий → сменить"))

    def test_ignored_check_is_not_stored(self):
        settings.update({"watch": {"ignore": "ttyd"}})
        self.collectors(internet=[watch.C("rt.ttyd", "router", "Терминал в браузере (ttyd)", "warn", "включён"),
                                  watch.C("net.direct", "internet", "Интернет", "ok", "")])
        watch.run_once()
        self.assertEqual([w["key"] for w in store.watch_all()], ["net.direct"])

    def test_unknown_that_is_no_longer_produced_leaves(self):
        store.watch_put("wifi.own", "wifi", "Своя Wi‑Fi сеть", "unknown", "не указано имя", time.time(), 0, False)
        self.collectors()
        watch.run_once()
        self.assertIsNone(store.watch_get("wifi.own"))

    def test_check_not_refreshed_for_hours_goes_stale(self):
        store.watch_put("rt.old", "router", "Старое", "bad", "x", 0, 5, True)
        store.watch_put("rt.fresh", "router", "Свежее", "bad", "x", 0, 5, True)
        gc.collect()
        import sqlite3
        c = sqlite3.connect(store._DB_PATH)
        with c:
            c.execute("UPDATE watch_checks SET last_ts=? WHERE key='rt.old'", (time.time() - 3 * 3600,))
        c.close()
        self.collectors()
        watch.run_once()
        self.assertEqual([w["key"] for w in store.watch_all()], ["rt.fresh"])

    def test_long_pause_between_rounds_is_written_down(self):
        self.collectors()
        watch._state["last_end"] = time.time() - 3 * 3600
        watch.run_once()
        self.assertEqual(self.log(), [("watch.gap", "warn")])
        self.assertIn("перерыв 3.0 ч", store.watch_log_since(0)[0]["detail"])
        self.assertTrue(any("Дозор не работал" in e["text"] for e in store.recent_events()))

    def test_normal_pause_is_not_a_gap(self):
        self.collectors()
        watch._state["last_end"] = time.time() - 600                             # under max(3 × 300 s, 15 min)
        watch.run_once()
        self.assertEqual(self.log(), [])

    def test_round_writes_a_timing_line_to_the_journal(self):
        self.collectors()
        watch.run_once()
        from backend import journal
        self.assertTrue(any("ТАЙМИНГ" in line and "круг 1 за" in line for line in journal.tail(store.data_dir())))


class SnapshotSummaryTest(Base):
    def test_empty_snapshot(self):
        s = watch.snapshot()
        self.assertEqual((s["groups"], s["bad"], s["warn"], s["ok"], s["interval"], s["enabled"]), ([], 0, 0, 0, 300, True))

    def test_groups_in_fixed_order_problems_first(self):
        store.watch_put("pc.a", "pc", "Б-проверка", "ok", "", 0, 0, False)
        store.watch_put("pc.b", "pc", "А-проверка", "ok", "", 0, 0, False)
        store.watch_put("pc.c", "pc", "Я-проверка", "bad", "", 0, 2, True)
        store.watch_put("pc.d", "pc", "Ю-проверка", "unknown", "", 0, 0, False)
        store.watch_put("net.x", "internet", "DNS", "warn", "", 0, 2, True)
        store.watch_put("zz.x", "no-such-group", "Чужое", "bad", "", 0, 2, True)
        s = watch.snapshot()
        self.assertEqual([g["id"] for g in s["groups"]], ["internet", "pc"])
        pc = s["groups"][1]
        self.assertEqual([i["title"] for i in pc["items"]], ["Я-проверка", "Ю-проверка", "А-проверка", "Б-проверка"])
        self.assertEqual((pc["bad"], pc["warn"], pc["ok"]), (1, 0, 2))
        self.assertEqual((s["bad"], s["warn"], s["ok"]), (1, 1, 2))
        self.assertEqual(s["state"]["round"], 0)

    def test_quiet_period(self):
        text = watch.summary(12)
        self.assertIn("дозор за 12 ч", text)
        self.assertIn("ничего не менялось", text)
        self.assertNotIn("Сейчас не в порядке", text)

    def test_summary_lists_events_in_time_order_and_what_is_still_open(self):
        t = time.time() - 3000
        a, b = self.chk("bad", "упал", key="rt.a", title="A"), self.chk("warn", "шумит", key="rt.b", title="B")
        watch.apply(a + b, t)
        watch.apply(a + b, t + 300)
        watch.apply(self.chk("ok", "ожил", key="rt.a", title="A"), t + 600)
        text = watch.summary(12)
        self.assertIn("Событий: 3 (сбоев и предупреждений 2)", text)
        self.assertLess(text.index("🔴 A: упал"), text.index("✅ A: восстановилось"))
        tail = text.split("Сейчас не в порядке:")[1]
        self.assertIn("⚠ B — шумит", tail)
        self.assertNotIn("A —", tail)

    def test_summary_period_cuts_older_events(self):
        store.watch_log_add("rt.a", "router", "A", "bad", "давно")
        gc.collect()
        import sqlite3
        c = sqlite3.connect(store._DB_PATH)
        with c:
            c.execute("UPDATE watch_log SET ts=?", (time.time() - 5 * 3600,))
        c.close()
        self.assertIn("ничего не менялось", watch.summary(1))
        self.assertIn("A: давно", watch.summary(12))


class MorningSummaryTest(Base):
    def at_hour(self, hour):
        real = time.localtime
        fixed = list(real())
        fixed[3] = hour
        fixed = time.struct_time(fixed)
        return mock.patch.object(watch.time, "localtime", side_effect=lambda *a: real(*a) if a else fixed)

    def test_sent_once_a_day_at_the_set_hour(self):
        settings.update({"watch": {"summary_hour": 8}})
        with self.at_hour(8):
            watch._maybe_summary()
            watch._maybe_summary()
        self.assertEqual(len(self.sent), 1)
        self.assertIn("дозор за 12 ч", self.sent[0])
        self.assertTrue(any("Утренняя сводка" in e["text"] for e in store.recent_events()))

    def test_other_hour_or_switched_off(self):
        settings.update({"watch": {"summary_hour": 8}})
        with self.at_hour(9):
            watch._maybe_summary()
        settings.update({"watch": {"summary_hour": -1}})
        with self.at_hour(8):
            watch._maybe_summary()
        self.assertEqual(self.sent, [])

    def test_next_day_sends_again(self):
        settings.update({"watch": {"summary_hour": 8}})
        with self.at_hour(8):
            watch._maybe_summary()
            watch._state["last_summary_day"] = "2000-01-01"
            watch._maybe_summary()
        self.assertEqual(len(self.sent), 2)


class KeepAwakeTest(unittest.TestCase):
    def test_macos_starts_and_stops_caffeinate(self):
        proc = mock.Mock()
        proc.poll.return_value = None
        with mock.patch.dict(watch._caffeinate, {"proc": None}), \
                mock.patch.object(watch.platform, "system", return_value="Darwin"), \
                mock.patch("subprocess.Popen", return_value=proc) as popen:
            watch.keep_awake(True)
            watch.keep_awake(True)                                              # already running: not started twice
            self.assertEqual(popen.call_count, 1)
            self.assertEqual(popen.call_args[0][0][:2], ["caffeinate", "-i"])
            watch.keep_awake(False)
            proc.terminate.assert_called_once()

    def test_other_systems_do_nothing(self):
        with mock.patch.object(watch.platform, "system", return_value="Linux"), mock.patch.object(watch, "_IS_WIN", False), \
                mock.patch("subprocess.Popen") as popen:
            watch.keep_awake(True)
            popen.assert_not_called()


if __name__ == "__main__":
    unittest.main()

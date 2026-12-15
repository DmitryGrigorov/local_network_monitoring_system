"""History of finds: new / back / gone, ports, router reports, Telegram batching.
python -m unittest discover -s tests"""
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from backend import store, history, notify, settings  # noqa: E402


class HistoryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.p = mock.patch.object(store, "_DB_PATH", os.path.join(self.tmp.name, "t.db"))
        self.p.start()
        store.init()
        history._pending.clear()
        history._last_report_ts.clear()
        self.sent = []
        self.ps = mock.patch.object(notify, "send", side_effect=lambda t: self.sent.append(t) or True)
        self.ps.start()

    def tearDown(self):
        self.ps.stop()
        self.p.stop()
        self.tmp.cleanup()

    def actions(self, kind):
        return [r["action"] for r in reversed(history.timeline(0, kind))]

    def test_device_new_gone_back(self):
        t0 = time.time() - 3 * 3600
        history.sighting("device", "aa", "phone", net_id="n", ts=t0, tell=True)
        # not seen for longer than GONE_AFTER → gone; seen again → back
        history.sweep_gone("device", "n", set(), now=t0 + history.GONE_AFTER + 60)
        history.sighting("device", "aa", "phone", net_id="n", ts=t0 + 2 * 3600)
        self.assertEqual(self.actions("device"), ["new", "gone", "back"])
        row = history.catalog("device")[0]
        self.assertEqual((row["state"], row["seen"]), ("present", 2))

    def test_short_absence_is_not_gone(self):
        now = time.time()
        history.sighting("device", "aa", "phone", net_id="n", ts=now - 60)
        history.sweep_gone("device", "n", set(), now=now)
        self.assertEqual(self.actions("device"), ["new"])

    def test_ports_opened_and_closed(self):
        h = {"mac": "aa", "ip": "192.168.50.5", "name": "cam"}
        telnet = {"port": 23, "service": "Telnet", "level": "high", "note": ""}
        history.record_ports(h, None, [])                 # first check: nothing open
        history.record_ports(h, [], [telnet])             # Telnet opened
        history.record_ports(h, [telnet], [])             # …and closed again
        self.assertEqual(self.actions("port"), ["opened", "closed"])

    def test_cached_router_report_recorded_once(self):
        rep = {"ok": True, "ts": 100.0, "sections": [{"title": "Соединения на необычные порты (сейчас)", "lines": [
            {"level": "warn", "text": "1 направлений:"}, {"level": "info", "text": "Mac → 1.2.3.4:8600 — 2 соед."}]}]}
        history.record_lansec(rep)
        history.record_lansec(rep)                        # same cached report again
        self.assertEqual(history.catalog("conn")[0]["seen"], 1)

    def test_flush_batches_and_respects_rules(self):
        history.sighting("network", "b1", "Neighbour", tell=True)
        history.sighting("device", "aa", "phone", tell=True)
        self.assertIsNotNone(history.flush())
        self.assertEqual(len(self.sent), 1)               # one message for everything
        self.assertIn("phone", self.sent[0])
        self.assertNotIn("Neighbour", self.sent[0])       # Wi-Fi finds are off by default
        self.assertIsNone(history.flush())                # nothing new — nothing sent

    def test_first_beacon_report_is_quiet(self):
        rep = {"ok": True, "ts": 1.0, "sections": [{"icon": "🎯", "title": "Чужие — 1", "items": ["x.ru — раз в 1 мин"]}]}
        history.record_beacons(rep)
        self.assertEqual(history._pending, [])
        rep2 = {"ok": True, "ts": 2.0, "sections": [{"icon": "🎯", "title": "Чужие — 1", "items": ["y.ru — раз в 1 мин"]}]}
        history.record_beacons(rep2)
        self.assertEqual([p[2] for p in history._pending], ["y.ru"])



class MessageFormatTest(unittest.TestCase):
    def test_beacon_item_both_orders(self):
        from backend import router
        a = router.parse_beacon_item("auth.tv.example — LivingRoom-TV · раз в 1 ч 30 мин · последний 12:00 · без метки")
        self.assertEqual((a["device"], a["period"], a["last"], a["about"]),
                         ("LivingRoom-TV", "раз в 1 ч 30 мин", "12:00", None))
        b = router.parse_beacon_item("ip-api.com — раз в 5 мин · 10 раз · Desk-PC · последний 12:30 · VPN узнаёт свой IP")
        self.assertEqual((b["device"], b["count"], b["about"]), ("Desk-PC", "10 раз", "VPN узнаёт свой IP"))

    def test_beacon_lines_no_repeats(self):
        from backend import router
        rep = {"sections": [
            {"icon": "🎯", "title": "Сейчас активно трекают — 1", "items": ["x.tv — TV · раз в 1 ч"]},
            {"icon": "🆕", "title": "Новые — 2", "items": ["y.ru — раз в 1 ч · 9 раз · PC", "x.tv — раз в 1 ч · 8 раз · TV"]}]}
        text = "\n".join(router.beacon_lines(rep))
        self.assertEqual(text.count("• x.tv"), 1)
        self.assertIn("предположение", text)
        self.assertIn("почему так думаю", text)
        self.assertIn("адрес сервера", text)
        self.assertIn("какое устройство стучится", text)
        from backend import classify
        self.assertIn("MyTracker", classify.owner("x.vk-analytics.ru"))
        self.assertIsNone(classify.owner("example.org"))

    def test_lansec_lines_group_connections(self):
        from backend import router
        rep = {"sections": [{"icon": "🔌", "title": "Соединения", "lines": [
            {"level": "warn", "text": "2 направлений:"},
            {"level": "info", "text": "Mac → 1.1.1.1:5555 — 3 соед."},
            {"level": "info", "text": "Mac → 2.2.2.2:6666 — 1 соед."}]}]}
        lines, n = router.lansec_lines(rep)
        self.assertEqual(n, 1)
        self.assertEqual(lines[1:], ["📱 Mac:", "   • 1.1.1.1:5555 — 3 соед.", "   • 2.2.2.2:6666 — 1 соед."])

    def test_new_device_alert_without_mac(self):
        import backend.app as A
        text = A.device_alert({"ip": "192.168.50.102", "mac": None, "hostname": None})
        self.assertEqual(text.count("192.168.50.102"), 1)
        self.assertIn("• MAC: не удалось узнать", text)


class GuessTest(unittest.TestCase):
    def test_data_guess_by_name_and_shape(self):
        from backend import classify
        g = classify.guess("antibot.shop.example", "SSL", up=40000, down=5000, period="раз в 1 мин")
        self.assertEqual((g["category"], g["confidence"]), ("antifraud", "высокая"))
        self.assertTrue(any("выгрузку" in w for w in g["why"]))
        self.assertEqual(classify.guess("zzz.example")["category"], "unknown")

    def test_device_guess(self):
        from backend import classify
        self.assertEqual(classify.device_guess("LivingRoom-TV")["type"], "tv")
        self.assertEqual(classify.device_guess("Desk-PC", domains=["ota.nvidia.com"])["confidence"], "высокая")
        self.assertEqual(classify.device_guess(None, ports=[{"port": 9100}])["type"], "printer")
        self.assertEqual(classify.device_guess(None, random_mac=True)["type"], "phone")
        self.assertEqual(classify.device_guess(None)["type"], "unknown")

    def test_trace_from_router_output(self):
        from backend import router
        urls = ("8\t01.02.2026 10:00:00\t02.02.2026 12:00:00\tauth.tv.example\t*\t192.168.50.140\t203.0.113.44:443\t(SSL)\n"
                "2\t02.02.2026 08:00:00\t02.02.2026 08:00:10\tcaptive.router.example/check\tMesh-2\t192.168.50.50\t203.0.113.13:80\t(HTTP)")
        conns = "192.168.50.140 203.0.113.44 443 2 3000 9000"
        with mock.patch.dict(router._cache, {"urls": (time.time(), {"ok": True, "out": urls}),
                                             "conns": (time.time(), {"ok": True, "out": conns})}, clear=True):
            t = router.trace(["auth.tv.example", "captive.router.example"], fetch=False)
        self.assertEqual((t["auth.tv.example"]["n"], t["auth.tv.example"]["up"], t["auth.tv.example"]["down"]), (8, 3000, 9000))
        self.assertEqual(t["captive.router.example"]["paths"], ["/check"])


if __name__ == "__main__":
    unittest.main()

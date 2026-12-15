"""Telegram notifications: message splitting, the sender on a fake HTTP layer, the queue, alert rules.
Nothing is sent: urllib and the worker thread are replaced, the token is invented.
python -m unittest discover -s tests"""
import gc
import io
import json
import os
import queue
import sys
import tempfile
import unittest
import urllib.error
import urllib.parse
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from backend import history, notify, settings, store  # noqa: E402

TOKEN = "111:invented-token"
MAC = "02:00:00:00:00:01"


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.p = mock.patch.object(store, "_DB_PATH", os.path.join(self.tmp.name, "t.db"))
        self.p.start()
        store.init()
        # a fresh queue, no worker, and no way to start a real one
        self.q = queue.Queue(maxsize=3)
        self.patches = [mock.patch.object(notify, "_q", self.q), mock.patch.object(notify, "_worker", None),
                        mock.patch.object(notify.threading, "Thread"),
                        mock.patch.dict(notify._last_error, {"text": None, "ts": 0.0}),
                        mock.patch.object(notify.urllib.request, "urlopen", side_effect=AssertionError("network call in a test"))]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        self.p.stop()
        gc.collect()                      # sqlite handles are closed by the collector; Windows won't delete an open file
        self.tmp.cleanup()

    def configure(self, enabled=True, token=TOKEN, chat_id="42"):
        settings.update({"tg": {"enabled": enabled, "token": token, "chat_id": chat_id}})

    def queued(self):
        out = []
        while not self.q.empty():
            out.append(self.q.get_nowait())
        return out


def response(body):
    r = mock.MagicMock()
    r.__enter__.return_value.read.return_value = json.dumps(body).encode()
    return r


def http_error(code, body):
    return urllib.error.HTTPError("https://api.telegram.org/x", code, "err", {}, io.BytesIO(body))


class SplitTest(unittest.TestCase):
    def test_short_text_is_one_part(self):
        self.assertEqual(notify.split("одна строка\nвторая"), ["одна строка\nвторая"])

    def test_empty_text_is_nothing_to_send(self):
        self.assertEqual(notify.split(""), [])

    def test_cut_only_on_line_breaks_and_nothing_is_lost(self):
        lines = [f"строка {i:03d}" for i in range(50)]
        parts = notify.split("\n".join(lines), limit=100)
        self.assertTrue(all(len(p) <= 100 for p in parts))
        self.assertEqual("\n".join(parts).splitlines(), lines)

    def test_part_may_be_exactly_the_limit(self):
        self.assertEqual(notify.split("aaaa\nbbbbb", limit=10), ["aaaa\nbbbbb"])
        self.assertEqual(notify.split("aaaa\nbbbbbb", limit=10), ["aaaa", "bbbbbb"])

    def test_line_longer_than_the_limit_is_cut_to_it(self):
        parts = notify.split("x" * 25 + "\nend", limit=10)
        self.assertEqual(parts, ["x" * 10, "end"])


class PostTest(unittest.TestCase):
    def post(self, **kw):
        with mock.patch.object(notify.urllib.request, "urlopen", **kw) as urlopen:
            res = notify._post(TOKEN, "sendMessage", {"chat_id": "42", "text": "привет"})
        self.req = urlopen.call_args[0][0]
        return res

    def test_accepted(self):
        self.assertEqual(self.post(return_value=response({"ok": True})), (True, None))
        self.assertEqual(self.req.full_url, f"https://api.telegram.org/bot{TOKEN}/sendMessage")
        self.assertEqual(urllib.parse.parse_qs(self.req.data.decode()), {"chat_id": ["42"], "text": ["привет"]})

    def test_refused_with_a_reason(self):
        self.assertEqual(self.post(return_value=response({"ok": False, "description": "chat not found"})), (False, "chat not found"))

    def test_refused_without_a_reason(self):
        self.assertEqual(self.post(return_value=response({"ok": False})), (False, "Telegram отказал"))

    def test_long_reason_is_cut(self):
        ok, err = self.post(return_value=response({"ok": False, "description": "x" * 500}))
        self.assertEqual(len(err), 200)

    def test_http_error_with_telegram_body(self):
        e = http_error(401, json.dumps({"ok": False, "description": "Unauthorized"}).encode())
        self.assertEqual(self.post(side_effect=e), (False, "Unauthorized"))

    def test_http_error_with_a_html_body(self):
        self.assertEqual(self.post(side_effect=http_error(502, b"<html>Bad Gateway</html>")), (False, "HTTP 502"))

    def test_network_failure_never_shows_the_token(self):
        e = OSError(f"cannot open https://api.telegram.org/bot{TOKEN}/sendMessage")
        ok, err = self.post(side_effect=e)
        self.assertFalse(ok)
        self.assertNotIn(TOKEN, err)
        self.assertIn("OSError", err)


class SendNowTest(Base):
    def test_not_configured(self):
        with mock.patch.object(notify, "_post") as post:
            self.assertEqual(notify.send_now("привет"), (False, "не задан токен бота или chat_id"))
            self.configure(chat_id="")
            self.assertFalse(notify.send_now("привет")[0])
            self.configure(token="", chat_id="42")
            settings.update({"tg": {"token_clear": True}})
            self.assertFalse(notify.send_now("привет")[0])
            post.assert_not_called()

    def test_works_even_when_telegram_is_switched_off(self):
        self.configure(enabled=False)                            # the «проверить» button
        with mock.patch.object(notify, "_post", return_value=(True, None)) as post:
            self.assertEqual(notify.send_now("привет"), (True, None))
        token, method, params = post.call_args[0]
        self.assertEqual((token, method, params["chat_id"], params["text"]), (TOKEN, "sendMessage", "42", "привет"))

    def test_long_text_goes_in_parts_in_order(self):
        self.configure()
        text = "\n".join(f"строка {i}" for i in range(900))
        with mock.patch.object(notify, "_post", return_value=(True, None)) as post:
            self.assertEqual(notify.send_now(text), (True, None))
        sent = [c[0][2]["text"] for c in post.call_args_list]
        self.assertGreater(len(sent), 1)
        self.assertEqual("\n".join(sent), text)

    def test_stops_at_the_first_refusal(self):
        self.configure()
        text = "\n".join(f"строка {i}" for i in range(900))
        with mock.patch.object(notify, "_post", side_effect=[(True, None), (False, "Too Many Requests"), (True, None)]) as post:
            self.assertEqual(notify.send_now(text), (False, "Too Many Requests"))
        self.assertEqual(post.call_count, 2)


class SendTest(Base):
    def test_switched_off_nothing_is_queued(self):
        self.configure(enabled=False)
        self.assertFalse(notify.send("привет"))
        self.assertEqual(self.queued(), [])
        notify.threading.Thread.assert_not_called()

    def test_queued_and_the_worker_is_started_once(self):
        self.configure()
        worker = notify.threading.Thread.return_value
        worker.is_alive.return_value = True
        self.assertTrue(notify.send("первое"))
        self.assertTrue(notify.send("второе"))
        self.assertEqual(self.queued(), ["первое", "второе"])
        self.assertEqual(notify.threading.Thread.call_count, 1)
        worker.start.assert_called_once()
        self.assertTrue(notify.threading.Thread.call_args.kwargs["daemon"])

    def test_dead_worker_is_restarted(self):
        self.configure()
        notify.threading.Thread.return_value.is_alive.return_value = False
        notify.send("первое")
        notify.send("второе")
        self.assertEqual(notify.threading.Thread.call_count, 2)

    def test_full_queue_drops_instead_of_blocking(self):
        self.configure()
        self.assertEqual([notify.send(f"m{i}") for i in range(5)], [True, True, True, False, False])
        self.assertEqual(self.queued(), ["m0", "m1", "m2"])


class WorkerTest(Base):
    class Stop(Exception):
        pass

    def run_worker(self, results):
        """Feed the worker loop one message per result, then break out of its endless loop."""
        for i in range(len(results)):
            self.q.put(f"m{i}")
        naps = {"n": 0}

        def sleep(_s):
            naps["n"] += 1
            if naps["n"] >= len(results):
                raise self.Stop()
        with mock.patch.object(notify, "send_now", side_effect=results) as send_now, \
                mock.patch.object(notify.time, "sleep", side_effect=sleep):
            with self.assertRaises(self.Stop):
                notify._run()
        return send_now

    def errors(self):
        return [e["text"] for e in store.recent_events() if e["kind"] == "error"]

    def test_messages_are_sent_in_order(self):
        send_now = self.run_worker([(True, None), (True, None)])
        self.assertEqual([c[0][0] for c in send_now.call_args_list], ["m0", "m1"])
        self.assertEqual(self.errors(), [])

    def test_same_failure_is_logged_once(self):
        self.run_worker([(False, "chat not found")] * 3)
        self.assertEqual(self.errors(), ["Telegram: chat not found"])

    def test_different_failure_is_logged_again(self):
        self.run_worker([(False, "chat not found"), (False, "Unauthorized")])
        self.assertEqual(sorted(self.errors()), ["Telegram: Unauthorized", "Telegram: chat not found"])

    def test_same_failure_an_hour_later_is_logged_again(self):
        self.run_worker([(False, "chat not found")])
        notify._last_error["ts"] -= 3601
        self.run_worker([(False, "chat not found")])
        self.assertEqual(len(self.errors()), 2)


class AlertTest(Base):
    def setUp(self):
        super().setUp()
        self.send = mock.patch.object(notify, "send", return_value=True).start()
        self.record = mock.patch.object(history, "record_alert").start()
        self.addCleanup(mock.patch.stopall)

    def events(self):
        return [(e["kind"], e["text"]) for e in store.recent_events()]

    def test_alert_goes_to_the_log_the_history_and_telegram(self):
        self.assertTrue(notify.alert("new_device", "⚠ новое устройство Phone-A"))
        self.assertEqual(self.events(), [("alert", "⚠ новое устройство Phone-A")])
        self.record.assert_called_once_with("⚠ новое устройство Phone-A")
        self.send.assert_called_once()
        self.assertTrue(self.send.call_args[0][0].endswith("\n⚠ новое устройство Phone-A"))

    def test_rule_switched_off_means_nothing_at_all(self):
        settings.update({"rules": {"new_device": False}})
        self.assertFalse(notify.alert("new_device", "⚠ новое устройство"))
        self.assertEqual(self.events(), [])
        self.record.assert_not_called()
        self.send.assert_not_called()

    def test_unknown_rule_counts_as_switched_on(self):
        self.assertTrue(notify.alert("brand_new_rule", "что-то"))
        self.send.assert_called_once()

    def test_muted_device_is_logged_but_not_sent(self):
        store.upsert_host(MAC, "192.168.50.10", "TV-B")
        store.set_host_rule(MAC, "mute")
        self.assertTrue(notify.alert("risky_port", "⚠ TV-B: открыт ADB", mac=MAC))
        self.assertEqual(len(self.events()), 1)
        self.send.assert_not_called()

    def test_watched_or_unknown_device_is_sent(self):
        store.upsert_host(MAC, "192.168.50.10", "TV-B")
        store.set_host_rule(MAC, "watch")
        notify.alert("risky_port", "⚠ TV-B", mac=MAC)
        notify.alert("risky_port", "⚠ кто-то", mac="02:00:00:00:00:99")
        self.assertEqual(self.send.call_count, 2)


if __name__ == "__main__":
    unittest.main()

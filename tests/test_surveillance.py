"""Surveillance analysis: knowledge base, the guess at what is sent, beacon rhythm, scoring,
programs of this computer and discovery traffic. All fixtures are invented."""
import gc
import json
import os
import struct
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from backend import analysis, classify, lanwatch, procnet, store, traffic, trackers  # noqa: E402

T0 = 1_800_000_000 // 86400 * 86400 + 12 * 3600          # some noon, UTC-ish; only differences matter


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.p = mock.patch.object(store, "_DB_PATH", os.path.join(self.tmp.name, "t.db"))
        self.p.start()
        store.init()

    def tearDown(self):
        self.p.stop()
        gc.collect()
        self.tmp.cleanup()


class TrackersTest(unittest.TestCase):
    def test_longest_suffix_wins(self):
        self.assertEqual(trackers.lookup("stat.boosty.to")["kind"], "analytics")
        self.assertEqual(trackers.lookup("api.boosty.to")["kind"], "app")

    def test_suffix_matches_on_label_boundary_only(self):
        self.assertIsNone(trackers.lookup("notadjust.com"))
        self.assertEqual(trackers.lookup("app.adjust.com")["company"], "Adjust")

    def test_unknown_and_empty(self):
        self.assertIsNone(trackers.lookup("example.com"))
        self.assertIsNone(trackers.lookup(""))
        self.assertIsNone(trackers.lookup(None))

    def test_case_and_trailing_dot(self):
        self.assertEqual(trackers.lookup("TS.Tracker-API.my.com.")["company"], "MyTracker (VK)")

    def test_risk_levels(self):
        self.assertEqual(trackers.lookup("x.peer2profit.global")["risk"], 3)
        self.assertEqual(trackers.lookup("x.c.lencr.org")["risk"], 0)
        self.assertIn(trackers.lookup("x.c.lencr.org")["kind"], trackers.BENIGN)

    def test_every_entry_has_a_known_kind(self):
        for suffix, _company, kind in trackers._DB:
            self.assertIn(kind, trackers.KINDS, suffix)
            self.assertEqual(suffix, suffix.lower().strip("."), suffix)

    def test_address_without_a_name_is_matched_by_network(self):
        self.assertEqual(trackers.lookup("149.154.160.1")["company"], "Telegram")
        self.assertEqual(trackers.lookup("104.16.0.1")["kind"], "hosting")
        self.assertIsNone(trackers.lookup("203.0.113.9"))

    def test_is_ip(self):
        self.assertTrue(trackers.is_ip("203.0.113.7"))
        self.assertTrue(trackers.is_ip("2001:db8::1"))
        self.assertFalse(trackers.is_ip("example.com"))
        self.assertFalse(trackers.is_ip("999.1.1.1"))


class GuessTest(unittest.TestCase):
    def test_known_server_beats_words_in_the_name(self):
        g = classify.guess("stat.boosty.to")
        self.assertEqual(g["company"], "Boosty — статистика")
        self.assertEqual(g["category"], "analytics")

    def test_word_is_not_matched_inside_another_word(self):
        self.assertNotEqual(classify.guess("static.example.com")["category"], "telemetry")   # «stat» ≠ «static»
        self.assertNotEqual(classify.guess("mytvision.example.com")["category"], "media")    # «tv» inside a word
        self.assertEqual(classify.guess("tv.example.com")["category"], "media")
        self.assertEqual(classify.guess("analytics.example.com")["category"], "telemetry")

    def test_plural_and_compound_names_are_still_recognised(self):
        self.assertEqual(classify.guess("stats.example.com")["category"], "telemetry")
        self.assertEqual(classify.guess("statistics.example.com")["category"], "telemetry")
        self.assertEqual(classify.guess("smarttv.example.com")["category"], "media")
        self.assertEqual(classify.guess("geoip.example.com")["category"], "location")

    def test_upload_is_counted_once(self):
        g = classify.guess("files.example.com", up=5_000_000, down=10_000, contacts=3)
        self.assertEqual(sum("больше, чем" in w for w in g["why"]), 1)

    def test_unverified_owner_is_said_as_a_guess(self):
        g = classify.guess("x.tmiaf.ru")
        self.assertTrue(any("предположительно" in w for w in g["why"]))
        self.assertTrue(classify.owner("x.tmiaf.ru").startswith("предположительно"))
        self.assertFalse(trackers.lookup("x.tmiaf.ru")["sure"])
        self.assertTrue(trackers.lookup("app.adjust.com")["sure"])

    def test_zone_is_not_a_word(self):
        self.assertEqual(classify.guess("example.tv")["category"], "unknown")

    def test_whole_label_words(self):
        self.assertEqual(classify.guess("id.example.com")["category"], "auth")
        self.assertNotEqual(classify.guess("video-id5.example.com")["category"], "auth")

    def test_shape_by_size_of_one_contact(self):
        self.assertEqual(classify.shape(600 * 10, 900 * 10, 10)[0], "ping")
        self.assertEqual(classify.shape(30_000 * 10, 5_000 * 10, 10)[0], "events")
        self.assertEqual(classify.shape(900_000 * 4, 20_000, 4)[0], "upload")
        self.assertEqual(classify.shape(900_000 * 4, 9_000_000 * 4, 4)[0], "exchange")
        self.assertIsNone(classify.shape(100, 100, 0))
        self.assertIsNone(classify.shape(None, 5, 3))

    def test_upload_overrides_a_harmless_category(self):
        g = classify.guess("cdn.example.com", up=5_000_000, down=10_000, contacts=3)
        self.assertEqual(g["category"], "upload")

    def test_stream_rates(self):
        self.assertEqual(classify.stream(250_000, 12)[0], "audio")
        self.assertEqual(classify.stream(6_000_000, 12)[0], "video")
        self.assertIsNone(classify.stream(250_000, 3))          # too short to be a stream
        self.assertIsNone(classify.stream(20_000, 30))          # too thin
        self.assertIsNone(classify.stream(1_500_000, 30))       # between voice and video — not claimed

    def test_owner_uses_knowledge_base_then_fragments(self):
        self.assertIn("Sentry", classify.owner("o1.ingest.sentry.io"))
        self.assertIsNone(classify.owner("example.com"))


class RhythmTest(unittest.TestCase):
    def test_even_beacon(self):
        p = analysis.periodicity([T0 + i * 300 for i in range(12)])
        self.assertTrue(p["regular"])
        self.assertEqual(p["period"], 300)
        self.assertEqual(p["jitter"], 0)

    def test_jittered_beacon_is_still_a_beacon(self):
        offs = [0, 40, -50, 30, -20, 55, -45, 10, 35, -30, 20, -10]
        p = analysis.periodicity([T0 + i * 600 + o for i, o in enumerate(offs)])
        self.assertTrue(p["regular"])
        self.assertGreater(p["jitter"], 0)

    def test_gap_while_computer_was_off_does_not_break_the_rhythm(self):
        ts = [T0 + i * 300 for i in range(8)] + [T0 + 86400 + i * 300 for i in range(8)]
        self.assertTrue(analysis.periodicity(ts)["regular"])

    def test_human_browsing_is_not_a_beacon(self):
        ts = [T0 + x for x in (0, 60, 120, 1900, 1960, 5400, 5460, 5520, 20000, 20060, 31000, 47000)]
        self.assertFalse(analysis.periodicity(ts)["regular"])

    def test_a_few_minutes_of_browsing_is_not_a_one_minute_beacon(self):
        self.assertFalse(analysis.periodicity([T0 + 60 * k for k in range(7)])["regular"])
        self.assertFalse(analysis.periodicity([T0 + 60 * k for k in range(30)])["regular"])
        self.assertTrue(analysis.periodicity([T0 + 60 * k for k in range(50)])["regular"])

    def test_a_longer_period_needs_half_an_hour(self):
        self.assertFalse(analysis.periodicity([T0 + 120 * k for k in range(8)])["regular"])
        self.assertTrue(analysis.periodicity([T0 + 120 * k for k in range(20)])["regular"])

    def test_too_few_contacts(self):
        self.assertIsNone(analysis.periodicity([T0, T0 + 300, T0 + 600]))

    def test_period_text(self):
        self.assertEqual(analysis.period_text(300), "раз в 5 мин")
        self.assertEqual(analysis.period_text(3600), "раз в 1 ч")
        self.assertEqual(analysis.period_text(4200), "раз в 1 ч 10 мин")

    def test_longest_stream(self):
        pts = [(T0 + i * 60, 250_000) for i in range(10)] + [(T0 + 700, 10)] + [(T0 + 800 + i * 60, 250_000) for i in range(4)]
        minutes, rate = analysis.longest_stream(pts)
        self.assertEqual((minutes, rate), (10, 250_000))
        self.assertEqual(analysis.longest_stream([(T0, 100)]), (0, 0))


def rows(ip, host, times, up=500, down=800, n=1):
    return [{"ts": t, "ip": ip, "host": host, "n": n, "up": up, "down": down} for t in times]


class FindingsTest(unittest.TestCase):
    NOW = T0 + 86000

    def find(self, rws, seen=None, marks=None, names=None):
        rep = analysis.findings(1, names or {}, now=self.NOW, rows=rws, seen=seen or {}, marks=marks or {})
        return rep, {(i["ip"], i["host"]): i for i in rep["items"]}

    def test_proxyware_is_high(self):
        _rep, by = self.find(rows("192.168.50.10", "node.peer2profit.global", [T0 + i * 300 for i in range(20)]))
        i = by[("192.168.50.10", "node.peer2profit.global")]
        self.assertEqual(i["level"], "high")
        self.assertEqual(i["period"], "раз в 5 мин")
        self.assertTrue(any("Peer2Profit" in w for w in i["why"]))

    def test_plumbing_is_low_even_when_regular(self):
        _rep, by = self.find(rows("192.168.50.10", "x.c.lencr.org", [T0 + i * 3600 for i in range(10)]))
        self.assertEqual(by[("192.168.50.10", "x.c.lencr.org")]["level"], "low")

    def test_owner_mark_lowers_the_score(self):
        rws = rows("192.168.50.10", "t.tracker-api.my.com", [T0 + i * 60 for i in range(60)])
        _r, a = self.find(rws)
        _r, b = self.find(rws, marks={"t.tracker-api.my.com": {"mark": "ok", "note": None}})
        k = ("192.168.50.10", "t.tracker-api.my.com")
        self.assertGreater(a[k]["score"], b[k]["score"])
        self.assertEqual(b[k]["level"], "low")
        self.assertEqual(b[k]["mark"], "ok")

    def test_new_for_device_needs_a_baseline(self):
        rws = rows("192.168.50.10", "new.example.com", [T0 + 80000])
        old = {("192.168.50.10", "old.example.com"): (self.NOW - 10 * 86400, self.NOW)}
        fresh = {("192.168.50.10", "new.example.com"): (T0 + 80000, T0 + 80000)}
        _r, with_base = self.find(rws, seen={**old, **fresh})
        _r, no_base = self.find(rws, seen=fresh)
        k = ("192.168.50.10", "new.example.com")
        self.assertTrue(with_base[k]["new"])
        self.assertFalse(no_base[k]["new"])          # the device itself is new to Bjorn: everything would be «new»

    def test_only_device_counts_when_there_are_other_devices(self):
        rws = (rows("192.168.50.10", "rare.example.com", [T0]) + rows("192.168.50.11", "common.example.com", [T0])
               + rows("192.168.50.12", "common.example.com", [T0]) + rows("192.168.50.10", "common.example.com", [T0]))
        _r, by = self.find(rws)
        self.assertTrue(any("только это устройство" in w for w in by[("192.168.50.10", "rare.example.com")]["why"]))
        self.assertFalse(any("только это устройство" in w for w in by[("192.168.50.10", "common.example.com")]["why"]))

    def test_voice_stream_from_a_speaker(self):
        rws = rows("192.168.50.20", "up.example.com", [T0 + i * 60 for i in range(15)], up=260_000, down=4_000)
        _r, by = self.find(rws, names={"192.168.50.20": "Speaker-A"})
        i = by[("192.168.50.20", "up.example.com")]
        self.assertEqual(i["stream"], "audio")
        self.assertEqual(i["device_type"], "speaker")
        self.assertIn("звук с микрофона (голос)", i["data"])
        self.assertIn(i["level"], ("medium", "high"))

    def test_addresses_outside_the_home_network_are_dropped_before_counting(self):
        rws = rows("192.168.50.10", "a.honeygain.com", [T0]) + rows("10.99.0.7", "b.honeygain.com", [T0])
        rep_ = analysis.findings(1, {}, now=self.NOW, rows=rws, seen={}, marks={}, own=lambda ip: ip.startswith("192.168.50."))
        self.assertEqual([i["ip"] for i in rep_["items"]], ["192.168.50.10"])
        self.assertEqual(sum(rep_["counts"].values()), 1)
        self.assertEqual((rep_["devices"], rep_["hosts"]), (1, 1))

    def test_unverified_owner_never_lowers_the_score(self):
        _r, by = self.find(rows("192.168.50.10", "x.tmiaf.ru", [T0]) + rows("192.168.50.10", "x.tbank.ru", [T0]))
        self.assertGreater(by[("192.168.50.10", "x.tmiaf.ru")]["score"], by[("192.168.50.10", "x.tbank.ru")]["score"])

    def test_steady_upload_from_a_computer_is_not_called_a_voice_stream(self):
        rws = rows("192.168.50.30", "logs.example.com", [T0 + i * 60 for i in range(15)], up=260_000, down=4_000)
        _r, by = self.find(rws, names={"192.168.50.30": "Office-PC"})
        i = by[("192.168.50.30", "logs.example.com")]
        self.assertEqual(i["device_type"], "pc")
        self.assertNotIn("Поток", i["title"])
        self.assertNotIn("звук с микрофона (голос)", i["data"])
        self.assertTrue(any("обычная выгрузка" in w for w in i["why"]))

    def test_nameless_device_is_not_accused_of_streaming(self):
        rws = rows("192.168.50.40", "up.example.com", [T0 + i * 60 for i in range(15)], up=6_000_000, down=4_000)
        _r, by = self.find(rws)
        i = by[("192.168.50.40", "up.example.com")]
        self.assertEqual(i["device_type"], "unknown")
        self.assertNotIn("Поток", i["title"])
        self.assertNotEqual(i["level"], "high")

    def test_bare_ip(self):
        _r, by = self.find(rows("192.168.50.10", "203.0.113.9", [T0]))
        self.assertTrue(any("голому IP" in w for w in by[("192.168.50.10", "203.0.113.9")]["why"]))

    def test_sorted_by_score_and_counts(self):
        rws = (rows("192.168.50.10", "x.c.lencr.org", [T0]) + rows("192.168.50.10", "a.honeygain.com", [T0]))
        rep, _by = self.find(rws)
        self.assertEqual(rep["items"][0]["host"], "a.honeygain.com")
        self.assertEqual(sum(rep["counts"].values()), 2)
        self.assertEqual(rep["devices"], 1)
        self.assertEqual(rep["hosts"], 2)

    def test_empty(self):
        rep, _ = self.find([])
        self.assertEqual(rep["items"], [])
        self.assertEqual(rep["minutes"], 0)

    def test_score_is_bounded(self):
        f = {"kb": trackers.lookup("a.honeygain.com"), "rhythm": {"regular": True, "period": 60, "jitter": 0.2, "n": 99},
             "new_for_device": True, "only_device": True, "devices_total": 5, "night_share": 1, "contacts": 99,
             "shape": ("upload", "x"), "stream": ("video", "y"), "device_type": "camera"}
        self.assertEqual(analysis.score(f)[0], 100)
        self.assertEqual(analysis.score({"kb": trackers.lookup("pool.ntp.org"), "mark": "ok"})[0], 0)


class StoreContactsTest(Base):
    def test_fold_records_contacts_per_minute(self):
        conns = [{"id": "a", "ip": "192.168.50.10", "host": "example.com", "route": "напрямую", "node": "", "up": 100, "down": 900},
                 {"id": "b", "ip": "192.168.50.10", "host": "example.com", "route": "S", "node": "N", "up": 50, "down": 10}]
        traffic._seen.clear()
        traffic._state["looked"] = True                     # not the first look after a start
        traffic.fold(conns, now=T0 + 5)
        got = store.contacts_since(0)
        self.assertEqual(len(got), 1)                       # two routes of one server merge into one contact row
        self.assertEqual((got[0]["n"], got[0]["up"], got[0]["down"]), (2, 150, 910))
        self.assertEqual(got[0]["ts"] % 60, 0)
        self.assertIn(("192.168.50.10", "example.com"), store.seen_all())

    def test_empty_look_is_not_a_new_start(self):
        traffic._seen.clear()
        traffic._state["looked"] = True
        traffic.fold([], now=T0)                            # sing-box restarted: no connections for one look
        traffic.fold([{"id": "a", "ip": "192.168.50.10", "host": "example.com", "route": "S", "node": "", "up": 800, "down": 5}],
                     now=T0 + 60)
        self.assertEqual(store.contacts_since(0)[0]["up"], 800)

    def test_first_look_counts_contacts_but_not_old_bytes(self):
        traffic._seen.clear()
        traffic._state.pop("looked", None)
        traffic.fold([{"id": "a", "ip": "192.168.50.10", "host": "example.com", "route": "S", "node": "", "up": 9_000_000, "down": 5}],
                     now=T0)
        got = store.contacts_since(0)[0]
        self.assertEqual((got["n"], got["up"], got["down"]), (1, 0, 0))
        traffic.fold([{"id": "a", "ip": "192.168.50.10", "host": "example.com", "route": "S", "node": "", "up": 9_000_700, "down": 5}],
                     now=T0 + 60)
        self.assertEqual(store.contacts_since(T0 + 60)[0]["up"], 700)

    def test_first_seen_is_kept_and_last_moves(self):
        store.contacts_add(T0, {("192.168.50.10", "example.com"): (1, 1, 1)})
        store.contacts_add(T0 + 600, {("192.168.50.10", "example.com"): (1, 1, 1)})
        first, last = store.seen_all()[("192.168.50.10", "example.com")]
        self.assertEqual((first, last), (T0, T0 + 600))

    def test_old_contacts_are_dropped_but_first_seen_stays(self):
        store.contacts_add(T0, {("192.168.50.10", "old.example.com"): (1, 1, 1)})
        store.contacts_add(T0 + 9 * 86400, {("192.168.50.10", "new.example.com"): (1, 1, 1)})
        self.assertEqual([r["host"] for r in store.contacts_since(0)], ["new.example.com"])
        self.assertIn(("192.168.50.10", "old.example.com"), store.seen_all())

    def test_marks(self):
        store.mark_set("example.com", "ok", "своё")
        self.assertEqual(store.marks_all()["example.com"], {"mark": "ok", "note": "своё"})
        store.mark_set("example.com", "watch")
        self.assertEqual(store.marks_all()["example.com"]["mark"], "watch")
        store.mark_set("example.com", "")
        self.assertEqual(store.marks_all(), {})

    def test_store_path_equals_direct_rows(self):
        rws = []
        for i in range(50):
            rws += rows("192.168.50.10", "t.tracker-api.my.com", [T0 + i * 60], up=600, down=300)
        for i in range(12):
            rws += rows("192.168.50.20", "up.example.com", [T0 + i * 60], up=260_000, down=4_000)
        rws += rows("192.168.50.10", "grow.example.com", [T0 + 600], up=5000, down=1, n=0)      # growth only, no new contact
        for r in rws:
            store.contacts_add(r["ts"], {(r["ip"], r["host"]): (r["n"], r["up"], r["down"])})
        names = {"192.168.50.20": "Speaker-A"}
        direct = analysis.findings(1, names, now=T0 + 4000, rows=rws, seen=store.seen_all(), marks={})
        stored = analysis.findings(1, names, now=T0 + 4000)
        self.assertEqual(stored, direct)
        self.assertEqual(stored["minutes"], 50)

    def test_report_is_cached_until_a_mark_changes(self):
        store.contacts_add(T0, {("192.168.50.10", "app.adjust.com"): (1, 700, 300)})
        analysis.forget_cache()
        with mock.patch.object(analysis, "findings", wraps=analysis.findings) as f:
            analysis.report(7)
            analysis.report(7)
            self.assertEqual(f.call_count, 1)
            analysis.forget_cache()
            analysis.report(7)
            self.assertEqual(f.call_count, 2)
        analysis.forget_cache()

    def test_findings_read_the_store(self):
        for i in range(10):
            store.contacts_add(T0 + i * 300, {("192.168.50.10", "app.adjust.com"): (1, 700, 300)})
        rep = analysis.findings(1, {"192.168.50.10": "Phone-A"}, now=T0 + 4000)
        self.assertEqual(rep["items"][0]["company"], "Adjust")
        self.assertEqual(rep["items"][0]["device"], "Phone-A")


class ProcnetTest(unittest.TestCase):
    # 8.8.8.8 / 1.1.1.1 stand for «some public server»: documentation ranges count as private in ipaddress
    PS = json.dumps({
        "procs": {"100": ["browser", "C:\\Apps\\browser.exe"], "200": ["updater", None]},
        "conns": [{"RemoteAddress": "8.8.8.8", "RemotePort": 443, "OwningProcess": 100},
                  {"RemoteAddress": "8.8.8.8", "RemotePort": 443, "OwningProcess": 100},
                  {"RemoteAddress": "1.1.1.1", "RemotePort": 8443, "OwningProcess": 200},
                  {"RemoteAddress": "192.168.50.1", "RemotePort": 80, "OwningProcess": 100},
                  {"RemoteAddress": "127.0.0.1", "RemotePort": 9000, "OwningProcess": 100}],
        "dns": [{"Entry": "App.Adjust.com", "Data": "8.8.8.8"}]})

    def test_parse_windows_keeps_only_outside_connections(self):
        got = procnet.parse_windows(self.PS)
        self.assertEqual(len(got), 3)
        self.assertEqual(got[0]["host"], "app.adjust.com")
        self.assertIsNone(got[2]["host"])

    def test_single_connection_object_and_garbage(self):
        one = json.dumps({"procs": {}, "conns": {"RemoteAddress": "8.8.8.8", "RemotePort": 443, "OwningProcess": 7}, "dns": []})
        self.assertEqual(procnet.parse_windows(one)[0]["process"], "pid 7")
        self.assertEqual(procnet.parse_windows("not json"), [])

    def test_summarise_groups_and_ranks(self):
        out = procnet.summarise(procnet.parse_windows(self.PS))
        self.assertEqual(len(out), 2)
        byp = {o["process"]: o for o in out}
        self.assertEqual(byp["browser"]["n"], 2)
        self.assertEqual(byp["browser"]["company"], "Adjust")
        self.assertFalse(byp["updater"]["named"])
        self.assertEqual(byp["updater"]["odd_ports"], [8443])

    def test_proxy_stand_in_addresses_are_kept(self):
        ps = json.dumps({"procs": {"9": ["tool", None]}, "dns": [{"Entry": "node.peer2profit.global", "Data": "198.18.0.5"}],
                         "conns": [{"RemoteAddress": "198.18.0.5", "RemotePort": 443, "OwningProcess": 9}]})
        out = procnet.summarise(procnet.parse_windows(ps))
        self.assertEqual(out[0]["host"], "node.peer2profit.global")
        self.assertTrue(out[0]["via_proxy"])
        self.assertEqual(out[0]["risk"], 3)

    def test_parse_lsof(self):
        text = ("COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n"
                "app 321 user 12u IPv4 0x1 0t0 TCP 192.168.50.10:50000->8.8.8.8:443 (ESTABLISHED)\n"
                "app 321 user 13u IPv4 0x1 0t0 TCP 192.168.50.10:50001->192.168.50.1:80 (ESTABLISHED)\n"
                "srv 400 user 5u IPv6 0x1 0t0 TCP [fd00::2]:50002->[fd00::9]:443 (ESTABLISHED)\n")
        got = procnet.parse_lsof(text)
        self.assertEqual([(g["process"], g["remote"], g["port"]) for g in got], [("app", "8.8.8.8", 443)])

    def test_report_survives_a_failed_read(self):
        procnet._cache.update(ts=0, rep=None)
        with mock.patch.object(procnet.subprocess, "run", side_effect=OSError("нет")):
            rep = procnet.report(max_age=0)
        self.assertFalse(rep["ok"])
        self.assertEqual(rep["items"], [])
        procnet._cache.update(ts=0, rep=None)


def dns_name(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"


class LanwatchTest(Base):
    def test_ssdp_search_and_announce(self):
        s = b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nST: ssdp:all\r\nMAN: \"ssdp:discover\"\r\n\r\n"
        self.assertEqual(lanwatch.parse_ssdp(s), ("search", "ssdp:all"))
        n = b"NOTIFY * HTTP/1.1\r\nNT: urn:schemas-upnp-org:device:MediaRenderer:1\r\n\r\n"
        self.assertEqual(lanwatch.parse_ssdp(n), ("announce", "urn:schemas-upnp-org:device:MediaRenderer:1"))
        self.assertIsNone(lanwatch.parse_ssdp(b"HTTP/1.1 200 OK\r\n\r\n"))

    def test_mdns_question(self):
        pkt = struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0) + dns_name("_googlecast._tcp.local") + struct.pack("!HH", 12, 1)
        self.assertEqual(lanwatch.parse_mdns(pkt), [("search", "_googlecast._tcp.local")])

    def test_mdns_answer_with_compression(self):
        q = dns_name("_airplay._tcp.local")
        pkt = (struct.pack("!HHHHHH", 0, 0x8400, 0, 1, 0, 0) + q + struct.pack("!HHIH", 12, 1, 120, 2) + b"\xc0\x0c")
        self.assertEqual(lanwatch.parse_mdns(pkt), [("announce", "_airplay._tcp.local")])

    def test_mdns_garbage_does_not_raise(self):
        self.assertEqual(lanwatch.parse_mdns(b"\x00"), [])
        lanwatch.parse_mdns(struct.pack("!HHHHHH", 0, 0, 5, 5, 0, 0) + b"\x05ab")
        lanwatch.parse_mdns(struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0) + b"\xc0\x0c")       # pointer to itself

    def test_explain(self):
        self.assertIn("Chromecast", lanwatch.explain("_googlecast._tcp.local"))
        self.assertIn("все устройства", lanwatch.explain("ssdp:all"))
        self.assertIsNone(lanwatch.explain("_unknown._tcp.local"))
        self.assertIn("подключение", lanwatch.explain("_matterc._udp.local"))
        self.assertNotIn("подключение", lanwatch.explain("_matter._tcp.local"))
        self.assertIsNone(lanwatch.explain("_happy._tcp.local"))               # «_hap» is a whole label, not a prefix

    def test_report_marks_seekers(self):
        lanwatch._buf.clear()
        lanwatch.record("192.168.50.20", "ssdp", "search", "ssdp:all")
        lanwatch.record("192.168.50.20", "ssdp", "search", "ssdp:all")
        lanwatch.record("192.168.50.30", "mdns", "announce", "_ipp._tcp.local")
        lanwatch.record("192.168.50.5", "mdns", "search", "_googlecast._tcp.local")
        rep = lanwatch.report({"192.168.50.20": "Speaker-A"}, own_ip="192.168.50.5")
        by = {d["ip"]: d for d in rep["devices"]}
        self.assertEqual(rep["devices"][0]["ip"], "192.168.50.20")          # the one mapping the whole network comes first
        self.assertTrue(by["192.168.50.20"]["wide"])
        self.assertEqual(by["192.168.50.20"]["searches"][0]["n"], 2)
        self.assertEqual(by["192.168.50.20"]["name"], "Speaker-A")
        self.assertFalse(by["192.168.50.30"]["seeker"])
        self.assertTrue(by["192.168.50.5"]["self"])
        self.assertEqual(lanwatch._buf, {})                                  # flushed to the local store


if __name__ == "__main__":
    unittest.main()

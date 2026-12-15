"""Traffic accounting: parsers of the router's output, growth arithmetic between two readings,
folding of live connections into daily totals, the per-device report. The router is never called:
router.run is replaced by canned answers.
python -m unittest discover -s tests"""
import gc
import json
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from backend import router, store, traffic  # noqa: E402

IP_A, IP_B = "192.168.50.10", "192.168.50.11"
NLBW_HEAD = '"ip"\t"conns"\t"rx_bytes"\t"rx_pkts"\t"tx_bytes"\t"tx_pkts"\n'


def conn(cid, ip=IP_A, host="example.com", route="Section", node="node-a", up=0, down=0):
    return {"id": cid, "ip": ip, "host": host, "route": route, "node": node, "up": up, "down": down}


def live(*connections):
    return json.dumps({"connections": list(connections)})


def ok(out):
    return {"ok": True, "out": out, "error": None, "ts": 0}


def fail(error="нет связи"):
    return {"ok": False, "out": "", "error": error, "ts": 0}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.p = mock.patch.object(store, "_DB_PATH", os.path.join(self.tmp.name, "t.db"))
        self.p.start()
        store.init()
        self.ps = mock.patch.dict(traffic._state, {"last": None, "error": None}, clear=True)
        self.ps.start()
        self.pseen = mock.patch.dict(traffic._seen, {}, clear=True)
        self.pseen.start()

    def tearDown(self):
        self.pseen.stop()
        self.ps.stop()
        self.p.stop()
        gc.collect()
        self.tmp.cleanup()

    def router(self, answers):
        """router.run replaced: answers = {command: result | [result per call]}; unknown commands fail."""
        calls = {}

        def run(name, timeout=45, max_age=0):
            a = answers.get(name, fail("нет ответа"))
            if isinstance(a, list):
                i = calls.get(name, 0)
                calls[name] = i + 1
                return a[min(i, len(a) - 1)]
            return a
        return mock.patch.object(router, "run", side_effect=run)

    def flows(self):
        return {(f["host"], f["route"]): f for f in store.flows_since("2000-01-01")}


class ParseLiveTest(unittest.TestCase):
    def one(self, **kw):
        c = {"id": "c1", "upload": 10, "download": 20, "chains": ["Sec__section"],
             "metadata": {"sourceIP": IP_A, "host": "Example.COM", "destinationIP": "10.99.0.7"}}
        c.update(kw)
        return traffic.parse_live(live(c))

    def test_not_json(self):
        self.assertEqual(traffic.parse_live("<html>502</html>"), [])
        self.assertEqual(traffic.parse_live(""), [])

    def test_no_connections(self):
        self.assertEqual(traffic.parse_live('{"connections": null}'), [])
        self.assertEqual(traffic.parse_live("{}"), [])

    def test_fields_and_lowercased_host(self):
        (c,) = self.one()
        self.assertEqual(c, {"id": "c1", "ip": IP_A, "host": "example.com", "route": "Sec", "node": "", "up": 10, "down": 20})

    def test_host_falls_back_to_destination_address(self):
        (c,) = self.one(metadata={"sourceIP": IP_A, "host": "", "destinationIP": "10.99.0.7"})
        self.assertEqual(c["host"], "10.99.0.7")

    def test_connection_without_id_source_or_destination_is_skipped(self):
        self.assertEqual(self.one(id=""), [])
        self.assertEqual(self.one(metadata={"sourceIP": "", "host": "example.com"}), [])
        self.assertEqual(self.one(metadata={"sourceIP": IP_A}), [])
        self.assertEqual(self.one(metadata=None), [])

    def test_missing_counters_are_zero(self):
        (c,) = self.one(upload=None, download=None)
        self.assertEqual((c["up"], c["down"]), (0, 0))

    def test_no_chain_or_direct_chain_is_direct(self):
        for chains in ([], None, ["direct"], ["DIRECT"], ["direct-out"], ["", None]):
            (c,) = self.one(chains=chains)
            self.assertEqual((c["route"], c["node"]), (traffic.DIRECT, ""), chains)

    def test_section_is_the_last_link_and_node_the_first(self):
        (c,) = self.one(chains=["node-a_10.99.0.9", "Sec__section__auto", "Sec__section"])
        self.assertEqual(c["route"], "Sec")
        self.assertEqual(c["node"], router.short("node-a_10.99.0.9"))
        self.assertNotIn("10.99.0.9", c["node"])                       # the node's address stays on the router

    def test_group_as_first_link_is_not_a_node(self):
        (c,) = self.one(chains=["Sec__section__auto", "Sec__section"])
        self.assertEqual((c["route"], c["node"]), ("Sec", ""))


class FoldTest(Base):
    def test_first_look_counts_bytes_and_the_connection(self):
        self.assertEqual(traffic.fold([conn("a", up=10, down=100)]), 1)
        f = self.flows()[("example.com", "Section")]
        self.assertEqual((f["up"], f["down"], f["conns"], f["node"]), (10, 100, 1, "node-a"))

    def test_second_look_adds_only_the_growth(self):
        traffic.fold([conn("a", up=10, down=100)])
        traffic.fold([conn("a", up=25, down=400)])
        f = self.flows()[("example.com", "Section")]
        self.assertEqual((f["up"], f["down"], f["conns"]), (25, 400, 1))

    def test_idle_connection_adds_nothing(self):
        traffic.fold([conn("a", up=10, down=100)], now=time.time() - 120)
        before = self.flows()[("example.com", "Section")]
        traffic.fold([conn("a", up=10, down=100)])
        after = self.flows()[("example.com", "Section")]
        self.assertEqual((after["up"], after["down"], after["conns"]), (10, 100, 1))
        self.assertEqual(after["last"], before["last"])                # «last» is the last time it moved

    def test_new_connection_without_bytes_is_still_a_visit(self):
        traffic.fold([conn("a")])
        f = self.flows()[("example.com", "Section")]
        self.assertEqual((f["up"], f["down"], f["conns"]), (0, 0, 1))

    def test_counter_that_went_down_is_not_subtracted(self):
        traffic.fold([conn("a", up=100, down=1000)])
        traffic.fold([conn("a", up=40, down=1200)])
        f = self.flows()[("example.com", "Section")]
        self.assertEqual((f["up"], f["down"]), (100, 1200))

    def test_connections_to_one_site_are_summed(self):
        traffic.fold([conn("a", up=1, down=10), conn("b", up=2, down=20), conn("c", host="tracker.example", up=5, down=5)])
        fl = self.flows()
        self.assertEqual((fl[("example.com", "Section")]["up"], fl[("example.com", "Section")]["down"],
                          fl[("example.com", "Section")]["conns"]), (3, 30, 2))
        self.assertEqual(fl[("tracker.example", "Section")]["conns"], 1)

    def test_same_site_by_another_route_is_a_separate_row(self):
        traffic.fold([conn("a", up=1, down=1), conn("b", route=traffic.DIRECT, node="", up=2, down=2)])
        self.assertEqual(set(self.flows()), {("example.com", "Section"), ("example.com", traffic.DIRECT)})

    def test_closed_connection_is_forgotten(self):
        traffic.fold([conn("a", up=10, down=10), conn("b", up=1, down=1)])
        traffic.fold([conn("b", up=1, down=1)])
        self.assertEqual(set(traffic._seen), {"b"})
        traffic.fold([conn("a", up=3, down=3), conn("b", up=1, down=1)])   # the id came back: a new connection
        f = self.flows()[("example.com", "Section")]
        self.assertEqual((f["up"], f["conns"]), (14, 3))

    def test_nothing_open(self):
        self.assertEqual(traffic.fold([]), 0)
        self.assertEqual(self.flows(), {})

    def test_day_is_taken_from_the_given_time(self):
        t = time.time() - 3 * 86400
        traffic.fold([conn("a", up=1, down=1)], now=t)
        day = time.strftime("%Y-%m-%d", time.localtime(t))
        self.assertEqual(len(store.flows_since(day)), 1)
        self.assertEqual(store.flows_since(time.strftime("%Y-%m-%d", time.localtime(t + 86400))), [])


class ParseTsvTest(unittest.TestCase):
    def test_empty_and_none(self):
        self.assertEqual(traffic.parse_tsv(""), {})
        self.assertEqual(traffic.parse_tsv(None), {})

    def test_rows(self):
        text = f"{IP_A}\tExample.com\t100\t1000\n{IP_B}\ttracker.example\t0\t7\n"
        self.assertEqual(traffic.parse_tsv(text), {(IP_A, "example.com"): (100, 1000), (IP_B, "tracker.example"): (0, 7)})

    def test_repeated_site_is_summed(self):
        text = f"{IP_A}\texample.com\t1\t10\n{IP_A}\tEXAMPLE.com\t2\t20\n"
        self.assertEqual(traffic.parse_tsv(text), {(IP_A, "example.com"): (3, 30)})

    def test_broken_lines_are_skipped(self):
        text = (f"{IP_A}\texample.com\t1\n"                      # too short
                f"{IP_A}\texample.com\tmany\t10\n"               # not a number
                f"{IP_A}\texample.com\t-5\t10\n"                 # negative
                f"{IP_A} example.com 1 10\n"                     # spaces instead of tabs
                "error: zb-traffic failed\n"
                f"{IP_A}\texample.com\t4\t40\textra\n")
        self.assertEqual(traffic.parse_tsv(text), {(IP_A, "example.com"): (4, 40)})


class GrowTest(unittest.TestCase):
    K = (IP_A, "example.com")

    def test_growth_is_the_difference(self):
        self.assertEqual(traffic.grow({self.K: (100, 1000)}, {self.K: (150, 1600)}), {self.K: (50, 600)})

    def test_unchanged_total_is_left_out(self):
        self.assertEqual(traffic.grow({self.K: (100, 1000)}, {self.K: (100, 1000)}), {})

    def test_reset_total_counts_as_all_new(self):
        self.assertEqual(traffic.grow({self.K: (100, 1000)}, {self.K: (20, 30)}), {self.K: (20, 30)})

    def test_each_direction_is_judged_on_its_own(self):
        self.assertEqual(traffic.grow({self.K: (100, 1000)}, {self.K: (20, 1500)}), {self.K: (20, 500)})
        self.assertEqual(traffic.grow({self.K: (100, 1000)}, {self.K: (100, 1001)}), {self.K: (0, 1)})

    def test_site_seen_for_the_first_time_counts_in_full(self):
        other = (IP_A, "tracker.example")
        self.assertEqual(traffic.grow({self.K: (1, 1)}, {self.K: (1, 1), other: (7, 9)}), {other: (7, 9)})

    def test_site_that_disappeared_gives_nothing(self):
        self.assertEqual(traffic.grow({self.K: (1, 1)}, {}), {})

    def test_stored_totals_with_a_timestamp_are_accepted(self):
        self.assertEqual(traffic.grow({self.K: (100, 1000, 1700000000.0)}, {self.K: (101, 1002)}), {self.K: (1, 2)})

    def test_zero_totals_are_left_out(self):
        self.assertEqual(traffic.grow({self.K: (5, 5)}, {(IP_B, "idle.example"): (0, 0)}), {})


class SaneTest(unittest.TestCase):
    MB = 1 << 20

    def test_no_yardstick(self):
        self.assertTrue(traffic.sane({(IP_A, ""): (1 << 40, 1 << 40)}, None))

    def test_nothing_grew(self):
        self.assertTrue(traffic.sane({}, (0, 0)))

    def test_limit_is_wan_plus_a_fifth_plus_slack(self):
        wan = (10 * self.MB, 100 * self.MB)                     # (up, down) through the internet port
        limit_down = 120 * self.MB + 64 * self.MB
        self.assertTrue(traffic.sane({(IP_A, ""): (0, limit_down)}, wan))
        self.assertFalse(traffic.sane({(IP_A, ""): (0, limit_down + 1)}, wan))

    def test_upload_is_checked_too(self):
        wan = (10 * self.MB, 100 * self.MB)
        limit_up = 12 * self.MB + 64 * self.MB
        self.assertTrue(traffic.sane({(IP_A, ""): (limit_up, 0)}, wan))
        self.assertFalse(traffic.sane({(IP_A, ""): (limit_up + 1, 0)}, wan))

    def test_devices_are_summed(self):
        g = {(IP_A, ""): (0, 60), (IP_B, ""): (0, 60)}
        self.assertTrue(traffic.sane(g, (0, 100), slack=0))      # 120 <= 100 * 1.2
        g[(IP_B, "")] = (0, 61)
        self.assertFalse(traffic.sane(g, (0, 100), slack=0))


class SmallParsersTest(unittest.TestCase):
    def test_iso(self):
        self.assertEqual(traffic._iso("01.02.2026 03:04:05"), "2026-02-01 03:04:05")
        self.assertEqual(traffic._iso("2026-02-01 03:04:05"), "2026-02-01 03:04:05")
        self.assertEqual(traffic._iso("01.02.26 03:04:05"), "01.02.26 03:04:05")    # two-digit year: left as it is
        self.assertEqual(traffic._iso(""), "")
        self.assertEqual(traffic._iso(None), "")

    def test_iso_dates_sort_in_time_order(self):
        stamps = ["31.01.2026 23:59:59", "01.02.2026 00:00:00", "15.12.2025 12:00:00"]
        self.assertEqual(sorted(stamps, key=traffic._iso), [stamps[2], stamps[0], stamps[1]])

    def test_nlbw_header_only_or_empty(self):
        self.assertEqual(traffic.parse_nlbw(""), {})
        self.assertEqual(traffic.parse_nlbw(NLBW_HEAD), {})

    def test_nlbw_rows_are_down_then_up(self):
        text = NLBW_HEAD + f'"{IP_A}"\t5\t1000\t3\t200\t2\n"{IP_B}"\t1\t0\t0\t0\t0\n'
        self.assertEqual(traffic.parse_nlbw(text), {IP_A: (1000, 200), IP_B: (0, 0)})

    def test_nlbw_broken_rows_are_skipped(self):
        text = NLBW_HEAD + f'"{IP_A}"\t5\t1000\t3\t200\n' + f'"{IP_A}"\t5\tlots\t3\t200\t2\n' + "\n"
        self.assertEqual(traffic.parse_nlbw(text), {})


class PollTest(Base):
    def test_live_connections_are_folded_and_state_is_clean(self):
        out = live({"id": "a", "upload": 5, "download": 50, "chains": ["direct"],
                    "metadata": {"sourceIP": IP_A, "host": "example.com"}})
        with self.router({"live": ok(out)}):
            self.assertTrue(traffic.poll())
        self.assertIsNone(traffic._state["error"])
        self.assertIsNotNone(traffic._state["last"])
        self.assertEqual(self.flows()[("example.com", traffic.DIRECT)]["down"], 50)

    def test_router_error_is_remembered_and_nothing_is_counted(self):
        with self.router({"live": fail("SSH не отвечает")}):
            self.assertFalse(traffic.poll())
        self.assertEqual(traffic._state["error"], "SSH не отвечает")
        self.assertEqual(self.flows(), {})


class PollCountersTest(Base):
    def nlbw(self, down, up, ip=IP_A):
        return ok(NLBW_HEAD + f'"{ip}"\t1\t{down}\t1\t{up}\t1\n')

    def tsv(self, up, down, host="example.com"):
        return ok(f"{IP_A}\t{host}\t{up}\t{down}\n")

    def today(self):
        return time.strftime("%Y-%m-%d")

    def test_first_reading_is_only_a_baseline(self):
        with self.router({"wan": ok("5000 500"), "devsites": self.tsv(100, 1000), "devdirect": self.tsv(1, 2),
                          "nlbw": self.nlbw(9000, 900)}):
            done = traffic.poll_counters()
        self.assertEqual(done, {"proxy": None, "direct": None, "total": None})
        for kind in ("proxy", "direct", "total"):
            self.assertEqual(store.usage_since("2000-01-01", kind), [], kind)
        self.assertEqual(store.counters_get("proxy")[(IP_A, "example.com")][:2], (100, 1000))
        self.assertEqual(store.counters_get("total")[(IP_A, "")][:2], (900, 9000))      # stored as (up, down)
        self.assertEqual(store.counters_get("wan")[("", "")][:2], (500, 5000))          # «rx tx» → (tx, rx)
        self.assertIsNotNone(traffic._state["counters"])

    def test_second_reading_adds_the_growth_to_today(self):
        with self.router({"wan": [ok("5000 500"), ok("9000 900")],
                          "devsites": [self.tsv(100, 1000), self.tsv(130, 1500)],
                          "devdirect": [self.tsv(1, 2), self.tsv(1, 2)],
                          "nlbw": [self.nlbw(9000, 900), self.nlbw(10000, 1000)]}):
            traffic.poll_counters()
            traffic.poll_counters()
        self.assertEqual(store.usage_since(self.today(), "proxy"), [{"ip": IP_A, "host": "example.com", "up": 30, "down": 500}])
        self.assertEqual(store.usage_since(self.today(), "direct"), [])                 # did not move
        self.assertEqual(store.usage_since(self.today(), "total"), [{"ip": IP_A, "host": "", "up": 100, "down": 1000}])
        self.assertNotIn("nlbw_bad", traffic._state)

    def test_failed_command_is_reported_and_the_others_still_run(self):
        with self.router({"wan": fail(), "devsites": fail("таймаут"), "devdirect": ok(""), "nlbw": self.nlbw(1, 1)}):
            done = traffic.poll_counters()
        self.assertEqual(done, {"proxy": "таймаут", "direct": "пусто", "total": None})
        self.assertEqual(store.counters_get("proxy"), {})
        self.assertEqual(store.counters_get("wan"), {})

    def test_garbage_from_the_wan_counter_is_ignored(self):
        with self.router({"wan": ok("eth0: no such device"), "nlbw": self.nlbw(1, 1)}):
            traffic.poll_counters()
        self.assertEqual(store.counters_get("wan"), {})

    def test_nlbw_growth_larger_than_the_internet_port_is_thrown_away(self):
        gb = 1 << 30
        with self.router({"wan": [ok("1000 1000"), ok("2000 2000")],
                          "nlbw": [self.nlbw(1000, 100), self.nlbw(400 * gb, 200)]}):
            traffic.poll_counters()
            traffic.poll_counters()
        self.assertEqual(store.usage_since("2000-01-01", "total"), [])
        self.assertIsNotNone(traffic._state.get("nlbw_bad"))
        self.assertEqual(store.counters_get("total")[(IP_A, "")][1], 400 * gb)          # the new baseline is kept

    def test_without_a_wan_reading_nlbw_is_trusted(self):
        with self.router({"wan": fail(), "nlbw": [self.nlbw(1000, 100), self.nlbw(5000, 300)]}):
            traffic.poll_counters()
            traffic.poll_counters()
        self.assertEqual(store.usage_since("2000-01-01", "total"), [{"ip": IP_A, "host": "", "up": 200, "down": 4000}])


class ReportTest(Base):
    def urls(self, *rows):
        """Rows as router.parse_urls returns them."""
        return mock.patch.object(router, "parse_urls", return_value=[
            dict({"n": 1, "first": "", "last": time.strftime("%d.%m.%Y %H:%M:%S"), "host": "example.com", "path": "",
                  "device": None, "ip": IP_A, "dst": "", "dport": "", "proto": ""}, **r) for r in rows])

    def report(self, answers=None, rows=(), **kw):
        answers = {"urls": ok("x"), "nlbw": ok(NLBW_HEAD)} if answers is None else answers
        with self.router(answers), self.urls(*rows):
            return traffic.report(**kw)

    def today(self):
        return time.strftime("%Y-%m-%d")

    def test_empty(self):
        rep = self.report()
        self.assertEqual((rep["devices"], rep["notes"], rep["top"], rep["mode"], rep["days"]), ([], [], [], "days", 1))
        self.assertEqual(rep["net"], {"proxy_down": 0, "proxy_up": 0, "direct_down": 0, "direct_up": 0})
        self.assertIsNone(rep["counting_since"])
        self.assertFalse(rep["nlbw_bad"])

    def test_unreadable_router_becomes_notes_not_an_error(self):
        rep = self.report({"urls": fail("нет связи"), "nlbw": fail(None)})
        self.assertEqual(len(rep["notes"]), 2)
        self.assertIn("urllogger", rep["notes"][0])
        self.assertIn("нет связи", rep["notes"][0])
        self.assertIn("nlbwmon", rep["notes"][1])

    def test_visits_are_summed_per_site_and_device(self):
        rep = self.report(rows=[{"n": 3, "path": "/a"}, {"n": 2, "path": "/b"}, {"n": 4, "host": "tracker.example", "path": "/"}])
        (d,) = rep["devices"]
        sites = {s["host"]: s for s in d["sites"]}
        self.assertEqual((d["visits"], d["site_count"]), (9, 2))
        self.assertEqual((sites["example.com"]["visits"], sites["example.com"]["paths"]), (5, ["/a", "/b"]))
        self.assertEqual(sites["tracker.example"]["paths"], [])            # «/» alone is not worth showing

    def test_old_visits_and_rows_without_address_are_dropped(self):
        old = time.strftime("%d.%m.%Y %H:%M:%S", time.localtime(time.time() - 3 * 86400))
        rows = [{"n": 1, "last": old}, {"n": 1, "ip": ""}, {"n": 1, "host": ""}]
        self.assertEqual(self.report(rows=rows, days=1)["devices"], [])
        self.assertEqual(self.report(rows=rows, days=7)["devices"][0]["visits"], 1)

    def test_last_visit_is_the_latest_and_sortable(self):
        t1 = time.localtime(time.time() - 7200)
        t2 = time.localtime(time.time() - 60)
        rep = self.report(rows=[{"last": time.strftime("%d.%m.%Y %H:%M:%S", t2)}, {"last": time.strftime("%d.%m.%Y %H:%M:%S", t1)}])
        self.assertEqual(rep["devices"][0]["sites"][0]["last"], time.strftime("%Y-%m-%d %H:%M:%S", t2))

    def test_own_name_beats_the_router_name(self):
        rows = [{"device": "router-name-a"}, {"ip": IP_B, "device": "router-name-b"}]
        rep = self.report(rows=rows, names={IP_A: "Phone-A"})
        names = {d["ip"]: d["name"] for d in rep["devices"]}
        self.assertEqual(names, {IP_A: "Phone-A", IP_B: "router-name-b"})

    def test_addresses_outside_the_home_network_are_dropped(self):
        rows = [{}, {"ip": "10.99.0.5", "host": "tracker.example"}]
        rep = self.report(rows=rows, own_net=lambda ip: ip.startswith("192.168.50."))
        self.assertEqual([d["ip"] for d in rep["devices"]], [IP_A])
        self.assertEqual([t["host"] for t in rep["top"]], ["example.com"])

    def test_routes_of_a_site_and_of_the_device(self):
        now = time.time()
        store.flows_add(self.today(), [((IP_A, "example.com", "Sec", "node-a"), [10, 100, 1]),
                                       ((IP_A, "example.com", traffic.DIRECT, ""), [1, 5, 1]),
                                       ((IP_A, "tracker.example", "Sec", "node-a"), [2, 20, 1])], now)
        (d,) = self.report()["devices"]
        site = {s["host"]: s for s in d["sites"]}["example.com"]
        self.assertEqual(site["routes"], [{"route": "Sec → node-a", "up": 10, "down": 100},
                                          {"route": traffic.DIRECT, "up": 1, "down": 5}])
        self.assertEqual(d["routes"], [{"route": "Sec → node-a", "up": 12, "down": 120},
                                       {"route": traffic.DIRECT, "up": 1, "down": 5}])

    def test_bytes_per_site_and_direct_as_total_minus_proxy(self):
        store.usage_add(self.today(), "proxy", {(IP_A, "example.com"): (10, 100)})
        store.usage_add(self.today(), "direct", {(IP_A, "tracker.example"): (1, 2)})
        store.usage_add(self.today(), "total", {(IP_A, ""): (50, 1000)})
        rep = self.report()
        (d,) = rep["devices"]
        self.assertEqual((d["proxy_up"], d["proxy_down"]), (10, 100))
        self.assertEqual((d["direct_up"], d["direct_down"], d["direct_known"]), (40, 900, True))
        sites = {s["host"]: s for s in d["sites"]}
        self.assertEqual((sites["example.com"]["up"], sites["example.com"]["down"]), (10, 100))
        self.assertEqual((sites["tracker.example"]["up"], sites["tracker.example"]["down"]), (1, 2))
        self.assertEqual(rep["net"], {"proxy_down": 100, "proxy_up": 10, "direct_down": 900, "direct_up": 40})

    def test_direct_never_goes_negative(self):
        store.usage_add(self.today(), "proxy", {(IP_A, "example.com"): (10, 100)})
        store.usage_add(self.today(), "total", {(IP_A, ""): (4, 40)})
        (d,) = self.report()["devices"]
        self.assertEqual((d["direct_up"], d["direct_down"]), (0, 0))

    def test_without_device_totals_direct_is_what_sing_box_saw(self):
        store.usage_add(self.today(), "direct", {(IP_A, "tracker.example"): (1, 2)})
        (d,) = self.report()["devices"]
        self.assertEqual((d["direct_up"], d["direct_down"], d["direct_known"]), (1, 2, True))

    def test_proxy_only_device_has_unknown_direct(self):
        store.usage_add(self.today(), "proxy", {(IP_A, "example.com"): (10, 100)})
        (d,) = self.report()["devices"]
        self.assertEqual((d["direct_up"], d["direct_down"], d["direct_known"]), (0, 0, False))

    def test_month_totals_only_for_known_or_home_devices(self):
        nl = ok(NLBW_HEAD + f'"{IP_A}"\t1\t7000\t1\t700\t1\n"{IP_B}"\t1\t3000\t1\t300\t1\n')
        rep = self.report({"urls": ok("x"), "nlbw": nl}, rows=[{}])
        (d,) = rep["devices"]                                        # IP_B was never seen and nobody vouched for it
        self.assertEqual((d["month_down"], d["month_up"]), (7000, 700))
        rep = self.report({"urls": ok("x"), "nlbw": nl}, rows=[{}], own_net=lambda ip: True)
        self.assertEqual({d["ip"]: d["month_down"] for d in rep["devices"]}, {IP_A: 7000, IP_B: 3000})

    def test_devices_and_sites_are_sorted_by_bytes_then_visits(self):
        store.usage_add(self.today(), "proxy", {(IP_B, "big.example"): (0, 5000), (IP_A, "small.example"): (0, 10),
                                                (IP_A, "medium.example"): (0, 500)})
        rep = self.report(rows=[{"n": 50, "host": "chatty.example"}])
        self.assertEqual([d["ip"] for d in rep["devices"]], [IP_B, IP_A])
        self.assertEqual([s["host"] for s in rep["devices"][1]["sites"]], ["medium.example", "small.example", "chatty.example"])

    def test_top_sites_across_the_network(self):
        store.usage_add(self.today(), "proxy", {(IP_A, "example.com"): (1, 9), (IP_B, "example.com"): (10, 90)})
        store.usage_add(self.today(), "direct", {(IP_A, "tracker.example"): (0, 5)})
        rep = self.report(rows=[{"n": 3}, {"n": 4, "ip": IP_B}])
        self.assertEqual(rep["top"][0], {"host": "example.com", "visits": 7, "bytes": 110, "devices": 2})
        self.assertEqual(rep["top"][1]["host"], "tracker.example")

    def test_all_time_uses_the_running_totals(self):
        store.usage_add(self.today(), "proxy", {(IP_A, "example.com"): (1, 1)})           # today's growth: not used
        store.usage_add(self.today(), "total", {(IP_A, ""): (9999, 9999)})
        store.counters_put("proxy", {(IP_A, "example.com"): (300, 5000)}, 12345.0)
        rep = self.report(days=0)
        (d,) = rep["devices"]
        self.assertEqual((rep["mode"], rep["counting_since"]), ("all", 12345.0))
        self.assertEqual((d["proxy_up"], d["proxy_down"]), (300, 5000))
        self.assertEqual((d["direct_down"], d["direct_known"]), (0, False))               # spans differ: not derived

    def test_broken_nlbw_flag_fades_with_the_period(self):
        traffic._state["nlbw_bad"] = time.time() - 3600
        self.assertTrue(self.report(days=1)["nlbw_bad"])
        traffic._state["nlbw_bad"] = time.time() - 2 * 86400
        self.assertFalse(self.report(days=1)["nlbw_bad"])
        self.assertTrue(self.report(days=7)["nlbw_bad"])

    def test_poll_state_is_passed_through(self):
        traffic._state.update(last=111.0, error="SSH не отвечает")
        rep = self.report()
        self.assertEqual((rep["polled"], rep["poll_error"]), (111.0, "SSH не отвечает"))


if __name__ == "__main__":
    unittest.main()

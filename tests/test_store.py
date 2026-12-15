"""SQLite store: key/value state, events, networks and readings, hosts, per-router settings,
night-watch tables, traffic counters. Every test works on a database in a temporary folder.
python -m unittest discover -s tests"""
import gc
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from backend import store  # noqa: E402

MAC_A, MAC_B, MAC_C = "02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:03"
NET_HOME, NET_OTHER = "gw:02:00:00:00:00:fe", "gw:02:00:00:00:00:fd"


def ap(bssid=MAC_A, ssid="Net-A", signal=50, **kw):
    d = {"bssid": bssid, "ssid": ssid, "signal": signal, "auth": "WPA2-Personal", "band": "2.4 GHz", "channel": 6}
    d.update(kw)
    return d


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.db = os.path.join(self.tmp.name, "t.db")
        self.p = mock.patch.object(store, "_DB_PATH", self.db)
        self.p.start()
        store.init()

    def tearDown(self):
        self.p.stop()
        gc.collect()                      # sqlite handles are closed by the collector; Windows won't delete an open file
        self.tmp.cleanup()

    def raw(self, sql, args=()):
        c = sqlite3.connect(self.db)
        try:
            with c:
                return c.execute(sql, args).fetchall()
        finally:
            c.close()


class InitTest(Base):
    def test_data_dir_is_the_folder_of_the_database(self):
        self.assertEqual(store.data_dir(), self.tmp.name)

    def test_init_twice_keeps_the_data(self):
        store.set_state("k", {"a": 1})
        store.upsert_host(MAC_A, "192.168.50.10", "Phone-A")
        store.init()
        self.assertEqual(store.get_state("k"), {"a": 1})
        self.assertEqual(store.count_hosts(), 1)

    def test_old_hosts_table_gets_the_new_columns(self):
        self.raw("DROP TABLE hosts")
        self.raw("CREATE TABLE hosts (mac TEXT PRIMARY KEY, ip TEXT, hostname TEXT, first_seen REAL, last_seen REAL)")
        self.raw("INSERT INTO hosts VALUES(?,?,?,?,?)", (MAC_A, "192.168.50.10", "Phone-A", 1.0, 2.0))
        store.init()
        h = store.get_host(MAC_A)
        for col in ("name", "trusted", "random_mac", "ports", "ports_ts", "net_id", "rule"):
            self.assertIn(col, h)
        self.assertEqual(h["hostname"], "Phone-A")


class StateTest(Base):
    def test_missing_key_gives_the_default(self):
        self.assertIsNone(store.get_state("nope"))
        self.assertEqual(store.get_state("nope", 7), 7)

    def test_round_trip_keeps_structure_and_unicode(self):
        value = {"список": [1, 2.5, None, True], "вложено": {"имя": "Phone-A"}}
        store.set_state("k", value)
        self.assertEqual(store.get_state("k"), value)

    def test_second_write_replaces_the_first(self):
        store.set_state("k", 1)
        store.set_state("k", "два")
        self.assertEqual(store.get_state("k"), "два")
        self.assertEqual(len(self.raw("SELECT * FROM state WHERE key='k'")), 1)

    def test_falsy_values_are_not_confused_with_missing(self):
        for v in (0, "", [], False):
            store.set_state("k", v)
            self.assertEqual(store.get_state("k", "default"), v)

    def test_value_that_is_not_json_comes_back_as_text(self):
        self.raw("INSERT INTO state(key, value) VALUES('legacy', 'not json at all')")
        self.assertEqual(store.get_state("legacy"), "not json at all")


class EventsTest(Base):
    def test_newest_first_and_limited(self):
        for i in range(5):
            store.add_event("scan", f"event {i}")
        ev = store.recent_events(3)
        self.assertEqual([e["text"] for e in ev], ["event 4", "event 3", "event 2"])
        self.assertEqual(set(ev[0]), {"ts", "kind", "text"})

    def test_empty_log(self):
        self.assertEqual(store.recent_events(), [])


class NetworksTest(Base):
    def test_first_sighting_is_new_then_not(self):
        self.assertTrue(store.upsert_network(ap(), "yard"))
        self.assertFalse(store.upsert_network(ap(), "yard"))
        self.assertEqual(store.count_networks(), 1)

    def test_best_signal_never_goes_down_but_current_signal_follows(self):
        for s in (40, 80, 30):
            store.upsert_network(ap(signal=s), "")
        (n,) = store.networks_with_history()
        self.assertEqual(n["best_signal"], 80)
        self.assertEqual(n["signal"], 30)
        self.assertEqual(n["spark"], [40, 80, 30])               # oldest first

    def test_spark_is_cut_to_the_last_points(self):
        for s in (10, 20, 30, 40):
            store.upsert_network(ap(signal=s), "")
        (n,) = store.networks_with_history(points=2)
        self.assertEqual(n["spark"], [30, 40])

    def test_update_refreshes_fields_but_not_first_seen(self):
        with mock.patch.object(store.time, "time", return_value=1000.0):
            store.upsert_network(ap(ssid="Old", channel=1), "")
        with mock.patch.object(store.time, "time", return_value=2000.0):
            store.upsert_network(ap(ssid="New", channel=11), "")
        (n,) = store.networks_with_history()
        self.assertEqual((n["ssid"], n["channel"], n["first_seen"], n["last_seen"], n["last_ts"]),
                         ("New", 11, 1000.0, 2000.0, 2000.0))

    def test_network_without_readings_falls_back_to_its_own_row(self):
        store.upsert_network(ap(signal=66), "")
        self.raw("DELETE FROM readings")
        (n,) = store.networks_with_history()
        self.assertEqual((n["spark"], n["signal"], n["last_ts"]), ([], 66, n["last_seen"]))

    def test_survey_matrix_best_signal_per_location_and_name(self):
        store.upsert_network(ap(MAC_A, "Net-A", 40), "yard")
        store.upsert_network(ap(MAC_B, "Net-A", 70), "yard")       # second transmitter of the same name
        store.upsert_network(ap(MAC_A, "Net-A", 20), "attic")
        store.upsert_network(ap(MAC_C, None, 55), "attic")         # hidden network
        store.upsert_network(ap(MAC_A, "Net-A", 99), "")           # no marker — not part of the survey
        m = store.survey_matrix()
        self.assertEqual(sorted(m["locations"]), ["attic", "yard"])
        self.assertEqual(sorted(m["ssids"]), ["(hidden)", "Net-A"])
        self.assertEqual(m["cells"]["yard||Net-A"], {"best": 70, "samples": 2})
        self.assertEqual(m["cells"]["attic||Net-A"], {"best": 20, "samples": 1})
        self.assertEqual(m["cells"]["attic||(hidden)"]["best"], 55)
        self.assertNotIn("yard||(hidden)", m["cells"])

    def test_survey_matrix_empty(self):
        self.assertEqual(store.survey_matrix(), {"locations": [], "ssids": [], "cells": {}})


class HostsTest(Base):
    def test_upsert_reports_new_and_trusted(self):
        self.assertEqual(store.upsert_host(MAC_A, "192.168.50.10", "Phone-A"), (True, False))
        store.set_host_meta(MAC_A, trusted=True)
        self.assertEqual(store.upsert_host(MAC_A, "192.168.50.11", None), (False, True))

    def test_upsert_keeps_known_hostname_and_network_when_new_ones_are_missing(self):
        store.upsert_host(MAC_A, "192.168.50.10", "Phone-A", net_id=NET_HOME)
        store.upsert_host(MAC_A, "192.168.50.99", None)
        h = store.get_host(MAC_A)
        self.assertEqual((h["ip"], h["hostname"], h["net_id"]), ("192.168.50.99", "Phone-A", NET_HOME))

    def test_device_seen_on_another_network_moves_there(self):
        store.upsert_host(MAC_A, "192.168.50.10", "Phone-A", net_id=NET_HOME)
        store.upsert_host(MAC_A, "10.99.0.10", "Phone-A", net_id=NET_OTHER)
        self.assertEqual(store.get_host(MAC_A)["net_id"], NET_OTHER)

    def test_first_seen_stays_last_seen_moves(self):
        with mock.patch.object(store.time, "time", return_value=1000.0):
            store.upsert_host(MAC_A, "192.168.50.10", "Phone-A")
        with mock.patch.object(store.time, "time", return_value=5000.0):
            store.upsert_host(MAC_A, "192.168.50.10", "Phone-A")
        h = store.get_host(MAC_A)
        self.assertEqual((h["first_seen"], h["last_seen"]), (1000.0, 5000.0))

    def test_get_host_unknown(self):
        self.assertIsNone(store.get_host(MAC_A))

    def test_meta_of_unknown_device_is_refused(self):
        self.assertFalse(store.set_host_meta(MAC_A, name="Phone-A"))

    def test_name_is_trimmed_cut_and_cleared(self):
        store.upsert_host(MAC_A, "192.168.50.10", None)
        self.assertTrue(store.set_host_meta(MAC_A, name="  " + "x" * 80 + "  "))
        self.assertEqual(store.get_host(MAC_A)["name"], "x" * 60)
        store.set_host_meta(MAC_A, name="   ")
        self.assertIsNone(store.get_host(MAC_A)["name"])

    def test_meta_none_leaves_fields_alone(self):
        store.upsert_host(MAC_A, "192.168.50.10", None)
        store.set_host_meta(MAC_A, name="TV-B", trusted=True)
        store.set_host_meta(MAC_A)
        h = store.get_host(MAC_A)
        self.assertEqual((h["name"], h["trusted"]), ("TV-B", 1))
        store.set_host_meta(MAC_A, trusted=False)
        self.assertEqual(store.get_host(MAC_A)["trusted"], 0)

    def test_rule_accepts_only_known_values(self):
        store.upsert_host(MAC_A, "192.168.50.10", None)
        self.assertFalse(store.set_host_rule(MAC_A, "shout"))
        self.assertTrue(store.set_host_rule(MAC_A, "watch"))
        self.assertEqual(store.get_host(MAC_A)["rule"], "watch")
        self.assertTrue(store.set_host_rule(MAC_A, ""))             # back to «как у всех»
        self.assertIsNone(store.get_host(MAC_A)["rule"])

    def test_rule_for_unknown_device(self):
        self.assertFalse(store.set_host_rule(MAC_A, "mute"))

    def test_ports_round_trip_and_flags_become_bool(self):
        store.upsert_host(MAC_A, "192.168.50.10", "TV-B", random_mac=True)
        ports = [{"port": 5555, "service": "ADB", "level": "high", "note": "отладка"}]
        store.set_host_ports(MAC_A, ports)
        (h,) = store.all_hosts()
        self.assertEqual(h["ports"], ports)
        self.assertIs(h["random_mac"], True)
        self.assertIs(h["trusted"], False)
        self.assertIsNotNone(h["ports_ts"])

    def test_never_checked_and_checked_empty_are_different(self):
        store.upsert_host(MAC_A, "192.168.50.10", None)
        self.assertIsNone(store.all_hosts()[0]["ports"])
        store.set_host_ports(MAC_A, [])
        self.assertEqual(store.all_hosts()[0]["ports"], [])         # checked, nothing open — not «не проверялось»
        self.assertIsNotNone(store.all_hosts()[0]["ports_ts"])

    def test_broken_ports_json_does_not_break_the_list(self):
        store.upsert_host(MAC_A, "192.168.50.10", None)
        self.raw("UPDATE hosts SET ports='{oops' WHERE mac=?", (MAC_A,))
        self.assertIsNone(store.all_hosts()[0]["ports"])

    def test_filter_by_network_and_by_all_the_others(self):
        store.upsert_host(MAC_A, "192.168.50.10", "Phone-A", net_id=NET_HOME)
        store.upsert_host(MAC_B, "10.99.0.5", "TV-B", net_id=NET_OTHER)
        store.upsert_host(MAC_C, "10.99.0.6", "PC-C")               # network unknown
        self.assertEqual([h["mac"] for h in store.all_hosts(NET_HOME)], [MAC_A])
        self.assertEqual({h["mac"] for h in store.all_hosts(NET_HOME, other=True)}, {MAC_B, MAC_C})
        self.assertEqual(len(store.all_hosts()), 3)
        self.assertEqual((store.count_hosts(), store.count_hosts(NET_HOME), store.count_hosts(NET_HOME, other=True)),
                         (3, 1, 2))

    def test_hosts_come_most_recent_first(self):
        with mock.patch.object(store.time, "time", return_value=1000.0):
            store.upsert_host(MAC_A, "192.168.50.10", None)
        with mock.patch.object(store.time, "time", return_value=2000.0):
            store.upsert_host(MAC_B, "192.168.50.11", None)
        self.assertEqual([h["mac"] for h in store.all_hosts()], [MAC_B, MAC_A])

    def test_forget_one_device(self):
        store.upsert_host(MAC_A, "192.168.50.10", None, net_id=NET_HOME)
        store.upsert_host(MAC_B, "192.168.50.11", None, net_id=NET_HOME)
        self.assertEqual(store.forget_hosts(mac=MAC_A), 1)
        self.assertEqual(store.forget_hosts(mac=MAC_A), 0)
        self.assertEqual([h["mac"] for h in store.all_hosts()], [MAC_B])

    def test_forget_everything_outside_the_current_network(self):
        store.upsert_host(MAC_A, "192.168.50.10", None, net_id=NET_HOME)
        store.upsert_host(MAC_B, "10.99.0.5", None, net_id=NET_OTHER)
        store.upsert_host(MAC_C, "10.99.0.6", None)
        self.assertEqual(store.forget_hosts(keep_net_id=NET_HOME), 2)
        self.assertEqual([h["mac"] for h in store.all_hosts()], [MAC_A])

    def test_known_net_ids_skip_devices_without_network(self):
        store.upsert_host(MAC_A, "192.168.50.10", None, net_id=NET_HOME)
        store.upsert_host(MAC_B, "192.168.50.11", None, net_id=NET_HOME)
        store.upsert_host(MAC_C, "10.99.0.6", None)
        self.assertEqual(store.known_net_ids(), [NET_HOME])


class DropIpKeyedTest(Base):
    def test_ip_keyed_row_folds_into_the_mac_one(self):
        ip = "192.168.50.20"
        with mock.patch.object(store.time, "time", return_value=1000.0):
            store.upsert_host(ip, ip, "PC-C")                        # old version: keyed by IP
        store.set_host_meta(ip, name="PC-C мой", trusted=True)
        with mock.patch.object(store.time, "time", return_value=9000.0):
            store.upsert_host(MAC_A, ip, "PC-C")
        store.drop_ip_keyed(ip, MAC_A)
        self.assertIsNone(store.get_host(ip))
        h = store.get_host(MAC_A)
        self.assertEqual((h["name"], h["trusted"], h["first_seen"]), ("PC-C мой", 1, 1000.0))

    def test_label_already_on_the_mac_row_wins(self):
        ip = "192.168.50.20"
        store.upsert_host(ip, ip, None)
        store.set_host_meta(ip, name="old label")
        store.upsert_host(MAC_A, ip, None)
        store.set_host_meta(MAC_A, name="new label")
        store.drop_ip_keyed(ip, MAC_A)
        self.assertEqual(store.get_host(MAC_A)["name"], "new label")

    def test_nothing_to_fold(self):
        store.upsert_host(MAC_A, "192.168.50.20", None)
        store.drop_ip_keyed("192.168.50.20", MAC_A)                  # no IP-keyed row
        self.assertEqual(store.count_hosts(), 1)

    def test_device_still_keyed_by_ip_is_not_deleted(self):
        ip = "192.168.50.20"
        store.upsert_host(ip, ip, None)
        store.drop_ip_keyed(ip, ip)
        self.assertIsNotNone(store.get_host(ip))


class NetmetaTest(Base):
    def test_unknown_network(self):
        self.assertIsNone(store.get_netmeta(NET_HOME))
        self.assertEqual(store.get_netmeta(), [])

    def test_none_keeps_empty_clears(self):
        store.set_netmeta(NET_HOME, label="Дом", ssid="Net-A", secret="blob")
        store.set_netmeta(NET_HOME, ssid="")
        m = store.get_netmeta(NET_HOME)
        self.assertEqual((m["label"], m["ssid"], m["secret"]), ("Дом", "", "blob"))

    def test_label_is_trimmed_and_cut_secret_is_stored_as_is(self):
        store.set_netmeta(NET_HOME, label="  " + "я" * 300, secret="  blob with spaces  ")
        m = store.get_netmeta(NET_HOME)
        self.assertEqual(m["label"], "я" * 200)
        self.assertEqual(m["secret"], "  blob with spaces  ")

    def test_list_is_most_recently_changed_first(self):
        with mock.patch.object(store.time, "time", return_value=1000.0):
            store.set_netmeta(NET_HOME, label="Дом")
        with mock.patch.object(store.time, "time", return_value=2000.0):
            store.set_netmeta(NET_OTHER, label="Дача")
        self.assertEqual([m["net_id"] for m in store.get_netmeta()], [NET_OTHER, NET_HOME])

    def test_forget(self):
        store.set_netmeta(NET_HOME, label="Дом")
        self.assertEqual(store.forget_netmeta(NET_HOME), 1)
        self.assertEqual(store.forget_netmeta(NET_HOME), 0)
        self.assertIsNone(store.get_netmeta(NET_HOME))


class WatchTablesTest(Base):
    def test_put_get_and_overwrite(self):
        self.assertIsNone(store.watch_get("rt.x"))
        store.watch_put("rt.x", "router", "X", "bad", "сломано", 100.0, 2, True, 7.5)
        w = store.watch_get("rt.x")
        self.assertEqual((w["grp"], w["title"], w["status"], w["detail"], w["since"], w["fails"], w["alerted"], w["value"]),
                         ("router", "X", "bad", "сломано", 100.0, 2, 1, 7.5))
        store.watch_put("rt.x", "router", "X", "ok", "работает", 200.0, 0, False)
        w = store.watch_get("rt.x")
        self.assertEqual((w["status"], w["since"], w["fails"], w["alerted"], w["value"]), ("ok", 200.0, 0, 0, None))
        self.assertEqual(len(store.watch_all()), 1)

    def test_all_is_ordered_by_group_then_title(self):
        store.watch_put("b", "router", "Б", "ok", "", 0, 0, False)
        store.watch_put("a", "router", "А", "ok", "", 0, 0, False)
        store.watch_put("c", "internet", "Я", "ok", "", 0, 0, False)
        self.assertEqual([w["key"] for w in store.watch_all()], ["c", "a", "b"])

    def test_drop(self):
        for k in ("a", "b", "c"):
            store.watch_put(k, "pc", k, "ok", "", 0, 0, False)
        store.watch_drop(["a", "c", "missing"])
        self.assertEqual([w["key"] for w in store.watch_all()], ["b"])
        store.watch_drop([])
        self.assertEqual(len(store.watch_all()), 1)

    def test_log_newest_first_with_limit_and_period(self):
        for i, t in enumerate((1000.0, 2000.0, 3000.0)):
            with mock.patch.object(store.time, "time", return_value=time.time() - 5000 + t):
                store.watch_log_add("k", "pc", "T", "bad", f"d{i}")
        self.assertEqual([e["detail"] for e in store.watch_log_since(0)], ["d2", "d1", "d0"])
        self.assertEqual([e["detail"] for e in store.watch_log_since(0, limit=2)], ["d2", "d1"])
        cut = time.time() - 5000 + 1500
        self.assertEqual([e["detail"] for e in store.watch_log_since(cut)], ["d2", "d1"])

    def test_log_of_one_check_oldest_first(self):
        store.watch_log_add("a", "pc", "A", "bad", "first")
        store.watch_log_add("b", "pc", "B", "bad", "other check")
        store.watch_log_add("a", "pc", "A", "ok", "second")
        self.assertEqual([e["detail"] for e in store.watch_log_key("a", 0)], ["first", "second"])
        self.assertEqual(store.watch_log_key("a", time.time() + 60), [])

    def test_log_older_than_a_month_is_pruned_on_the_next_write(self):
        self.raw("INSERT INTO watch_log(ts, key, grp, title, status, detail) VALUES(?,?,?,?,?,?)",
                 (time.time() - 31 * 86400, "old", "pc", "Old", "bad", "x"))
        self.raw("INSERT INTO watch_log(ts, key, grp, title, status, detail) VALUES(?,?,?,?,?,?)",
                 (time.time() - 29 * 86400, "recent", "pc", "Recent", "bad", "x"))
        store.watch_log_add("new", "pc", "New", "bad", "x")
        self.assertEqual({e["key"] for e in store.watch_log_since(0)}, {"recent", "new"})


class TrafficTablesTest(Base):
    K = ("192.168.50.10", "example.com", "Section", "node-a")

    def today(self, back=0):
        return time.strftime("%Y-%m-%d", time.localtime(time.time() - back * 86400))

    def test_flows_add_up_within_a_day(self):
        now = time.time()
        store.flows_add(self.today(), [(self.K, [10, 100, 1])], now)
        store.flows_add(self.today(), [(self.K, [5, 50, 0])], now + 60)
        (f,) = store.flows_since(self.today())
        self.assertEqual((f["ip"], f["host"], f["route"], f["node"]), self.K)
        self.assertEqual((f["up"], f["down"], f["conns"], f["last"]), (15, 150, 1, now + 60))

    def test_flows_since_sums_days_and_respects_the_start(self):
        now = time.time()
        store.flows_add(self.today(2), [(self.K, [1, 2, 1])], now)
        store.flows_add(self.today(1), [(self.K, [10, 20, 1])], now)
        store.flows_add(self.today(0), [(self.K, [100, 200, 1])], now)
        self.assertEqual(store.flows_since(self.today(1))[0]["up"], 110)
        self.assertEqual(store.flows_since(self.today(2))[0]["conns"], 3)
        self.assertEqual(store.flows_since("9999-01-01"), [])

    def test_different_routes_stay_separate_rows(self):
        other = self.K[:2] + ("напрямую", "")
        store.flows_add(self.today(), [(self.K, [1, 1, 1]), (other, [2, 2, 1])], time.time())
        self.assertEqual(len(store.flows_since(self.today())), 2)

    def test_flows_empty_batch_is_a_no_op(self):
        store.flows_add(self.today(), [], time.time())
        self.assertEqual(store.flows_since("2000-01-01"), [])

    def test_flows_older_than_a_month_are_pruned(self):
        now = time.time()
        store.flows_add(self.today(40), [(self.K, [1, 1, 1])], now - 40 * 86400)
        store.flows_add(self.today(), [(self.K, [2, 2, 1])], now)
        self.assertEqual([f["up"] for f in store.flows_since("2000-01-01")], [2])

    def test_counters_put_replaces_the_whole_kind_only(self):
        store.counters_put("proxy", {("192.168.50.10", "example.com"): (1, 2), ("192.168.50.11", "tracker.example"): (3, 4)}, 100.0)
        store.counters_put("direct", {("192.168.50.10", "example.com"): (9, 9)}, 100.0)
        store.counters_put("proxy", {("192.168.50.10", "example.com"): (5, 6)}, 200.0)
        self.assertEqual(store.counters_get("proxy"), {("192.168.50.10", "example.com"): (5, 6, 200.0)})
        self.assertEqual(store.counters_get("direct"), {("192.168.50.10", "example.com"): (9, 9, 100.0)})
        self.assertEqual(store.counters_get("total"), {})

    def test_usage_adds_up_and_skips_zero_rows(self):
        k = ("192.168.50.10", "example.com")
        store.usage_add(self.today(), "proxy", {k: (10, 100), ("192.168.50.11", "idle.example"): (0, 0)})
        store.usage_add(self.today(), "proxy", {k: (1, 0)})
        rows = store.usage_since(self.today(), "proxy")
        self.assertEqual(rows, [{"ip": k[0], "host": k[1], "up": 11, "down": 100}])

    def test_usage_since_sums_days_and_keeps_kinds_apart(self):
        k = ("192.168.50.10", "example.com")
        store.usage_add(self.today(1), "proxy", {k: (1, 10)})
        store.usage_add(self.today(0), "proxy", {k: (2, 20)})
        store.usage_add(self.today(0), "direct", {k: (500, 500)})
        self.assertEqual(store.usage_since(self.today(1), "proxy")[0]["down"], 30)
        self.assertEqual(store.usage_since(self.today(0), "proxy")[0]["down"], 20)
        self.assertEqual(store.usage_since(self.today(0), "total"), [])

    def test_usage_empty_batch_is_a_no_op(self):
        store.usage_add(self.today(), "proxy", {})
        self.assertEqual(store.usage_since("2000-01-01", "proxy"), [])

    def test_usage_older_than_two_months_is_pruned(self):
        k = ("192.168.50.10", "example.com")
        store.usage_add(self.today(70), "proxy", {k: (1, 1)})
        store.usage_add(self.today(), "proxy", {k: (2, 2)})
        self.assertEqual(store.usage_since("2000-01-01", "proxy")[0]["up"], 2)

    def test_counting_started_at_the_earliest_counter(self):
        self.assertIsNone(store.usage_first_day())
        store.counters_put("proxy", {("192.168.50.10", "example.com"): (1, 2)}, 500.0)
        store.counters_put("total", {("192.168.50.10", ""): (1, 2)}, 300.0)
        self.assertEqual(store.usage_first_day(), 300.0)


if __name__ == "__main__":
    unittest.main()

"""The game layer: XP per event, the rank ladder, achievement tiers and secrets, one-shot effects.
python -m unittest discover -s tests"""
import gc
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from backend import game, store  # noqa: E402


def mac(i):
    return f"02:00:00:00:00:{i:02x}"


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

    def hosts(self, n, trusted=0):
        for i in range(n):
            store.upsert_host(mac(i), f"192.168.50.{10 + i}", f"Device-{i}")
        for i in range(trusted):
            store.set_host_meta(mac(i), trusted=True)

    def networks(self, n):
        for i in range(n):
            store.upsert_network({"bssid": f"02:00:00:00:01:{i:02x}", "ssid": f"Net-{i}", "signal": 50}, "")

    def patch_state(self, **kw):
        s = game.load()
        s.update(kw)
        game.save(s)

    def events(self, kind):
        return [e["text"] for e in store.recent_events(200) if e["kind"] == kind]

    def ach(self, snap, key):
        return next(a for a in snap["achievements"] if a["key"] == key)


class LadderTest(unittest.TestCase):
    def test_ladder_starts_at_zero_and_only_goes_up(self):
        xs = [r[3] for r in game.RANKS]
        self.assertEqual(xs[0], 0)
        self.assertEqual(xs, sorted(set(xs)))

    def test_rank_index_at_the_thresholds(self):
        cases = [(-5, 0), (0, 0), (99, 0), (100, 1), (249, 1), (250, 2), (15999, 10), (16000, 11), (10 ** 9, 11)]
        self.assertEqual([game.rank_index(xp) for xp, _ in cases], [want for _, want in cases])

    def test_tier_is_the_number_of_thresholds_reached(self):
        th = [3, 8, 15, 30]
        self.assertEqual([game._tier_of(v, th) for v in (0, 2, 3, 7, 8, 29, 30, 1000)], [0, 0, 1, 1, 2, 3, 4, 4])
        self.assertEqual([game._tier_of(v, [1]) for v in (0, 1, 5)], [0, 1, 1])

    def test_every_track_fits_the_tier_table(self):
        for key, _icon, _title, _what, _stat, th in game.TRACKS:
            self.assertTrue(1 <= len(th) <= len(game.TIERS), key)
            self.assertEqual(th, sorted(th), key)


class StateTest(Base):
    def test_first_load_creates_a_fresh_state_of_the_current_version(self):
        s = game.load()
        self.assertEqual((s["xp"], s["v"], s["tiers"], s["secrets"], s["fx"], s["rank_seen"]), (0, game.VERSION, {}, [], [], None))
        self.assertEqual(store.get_state("game")["v"], game.VERSION)

    def test_old_state_gets_the_missing_fields_but_keeps_its_own(self):
        store.set_state("game", {"xp": 730, "unlocked": ["first_blood"]})
        s = game.load()
        self.assertEqual((s["xp"], s["unlocked"], s["v"]), (730, ["first_blood"], 0))        # v 0: the ladder is new to it
        for k in ("tiers", "secrets", "counts", "flags", "nets", "fx"):
            self.assertIn(k, s)


class AwardTest(Base):
    def test_xp_per_event(self):
        got = [game.award(k) for k in ("new_ap", "new_ssid", "new_host", "scan", "new_location", "band_5", "audit", "harden")]
        self.assertEqual(got, [25, 15, 20, 2, 10, 10, 15, 30])
        self.assertEqual(game.load()["xp"], 127)

    def test_events_are_counted(self):
        for _ in range(3):
            game.award("scan")
        game.award("audit")
        self.assertEqual(game.load()["counts"], {"scan": 3, "audit": 1})

    def test_unknown_event_pays_nothing_but_is_counted(self):
        self.assertEqual(game.award("made_up"), 0)
        s = game.load()
        self.assertEqual((s["xp"], s["counts"]), (0, {"made_up": 1}))
        self.assertEqual(self.events("xp"), [])

    def test_xp_goes_to_the_log_except_for_plain_scans(self):
        game.award("scan")
        game.award("new_host", "Phone-A")
        self.assertEqual(self.events("xp"), ["+20 XP · Phone-A"])

    def test_discoveries_stamp_the_discovery_time(self):
        game.award("audit")
        self.assertEqual(game.load()["last_discovery_ts"], 0)
        game.award("new_ap")
        self.assertAlmostEqual(game.load()["last_discovery_ts"], time.time(), delta=5)

    def test_5ghz_flag(self):
        self.assertFalse(game.load()["seen_5ghz"])
        game.award("band_5")
        self.assertTrue(game.load()["seen_5ghz"])

    def at_hour(self, hour):
        t = list(time.localtime())
        t[3] = hour
        return mock.patch.object(game.time, "localtime", return_value=time.struct_time(t))

    def test_scan_at_night_sets_the_owl_flag(self):
        with self.at_hour(3):
            game.award("new_ap")                                # not a scan
            self.assertNotIn("night_owl", game.load()["flags"])
            game.award("scan")
        self.assertTrue(game.load()["flags"]["night_owl"])

    def test_scan_by_day_does_not(self):
        with self.at_hour(4):
            game.award("scan")
        self.assertNotIn("night_owl", game.load()["flags"])


class MarkObserveTest(Base):
    def test_mark_sets_and_changes_a_flag(self):
        game.mark("hidden_seen")
        self.assertIs(game.load()["flags"]["hidden_seen"], True)
        game.mark("clean_audit", False)
        self.assertIs(game.load()["flags"]["clean_audit"], False)

    def test_networks_are_remembered_once(self):
        for n in ("gw:a", "gw:b", "gw:a", None, ""):
            game.observe(net_id=n)
        self.assertEqual(game.load()["nets"], ["gw:a", "gw:b"])

    def test_loudest_scan_only_grows(self):
        for n in (5, 12, 7, None, 0):
            game.observe(live=n)
        self.assertEqual(game.load()["max_live"], 12)

    def test_nothing_new_nothing_saved(self):
        game.observe(net_id="gw:a", live=3)
        with mock.patch.object(game, "save") as save:
            game.observe(net_id="gw:a", live=3)
            game.mark("x", None)                                # flag already «not set»
            save.assert_not_called()


class MoodTest(unittest.TestCase):
    def mood(self, disc, act):
        now = time.time()
        return game._mood({"last_discovery_ts": now - disc, "last_activity": now - act})

    def test_moods(self):
        self.assertEqual(self.mood(2, 2), "excited")
        self.assertEqual(self.mood(60, 5), "hunting")
        self.assertEqual(self.mood(600, 60), "idle")
        self.assertEqual(self.mood(600, 600), "resting")

    def test_state_without_timestamps_is_resting(self):
        self.assertEqual(game._mood({}), "resting")

    def test_every_mood_has_a_face(self):
        self.assertEqual(set(game._FACES), {"excited", "hunting", "idle", "resting"})


class SnapshotTest(Base):
    def test_fresh_game(self):
        s = game.snapshot(0)
        self.assertEqual((s["xp"], s["level"], s["levels"], s["rune"]), (0, 1, len(game.RANKS), "ᚠ"))
        self.assertEqual(s["rank"], "Þræll — Новобранец")
        self.assertEqual(s["progress"], {"into": 0, "span": 100, "to_next": 100, "pct": 0})
        self.assertEqual((s["ach_got"], s["ach_total"]), (0, sum(len(t[5]) for t in game.TRACKS) + len(game.SECRETS)))
        self.assertEqual([l["state"] for l in s["ladder"]][:2], ["current", "locked"])
        self.assertTrue(all(not a["done"] and a["tier"] == 0 and a["tier_id"] is None for a in s["achievements"]))
        self.assertEqual(game.take_fx(), [])
        self.assertEqual(game.load()["rank_seen"], 0)

    def test_progress_inside_a_rank(self):
        self.patch_state(xp=160)
        s = game.snapshot(0)
        self.assertEqual(s["level"], 2)
        self.assertEqual(s["progress"], {"into": 60, "span": 150, "to_next": 90, "pct": 40})
        self.assertEqual([l["state"] for l in s["ladder"]][:3], ["done", "current", "locked"])

    def test_top_rank_has_nowhere_to_go(self):
        self.patch_state(xp=20000)
        s = game.snapshot(0)
        self.assertEqual(s["level"], len(game.RANKS))
        self.assertEqual((s["progress"]["pct"], s["progress"]["to_next"]), (100, 0))
        self.assertEqual({l["state"] for l in s["ladder"][:-1]}, {"done"})

    def test_reaching_a_tier_pays_once_and_queues_one_effect(self):
        game.snapshot(0)
        self.hosts(3)
        s = game.snapshot(0)
        self.assertEqual(s["xp"], 20)                           # bronze
        w = self.ach(s, "watchman")
        self.assertEqual((w["tier"], w["tier_id"], w["tier_name"], w["value"], w["target"], w["next_xp"]),
                         (1, "bronze", "Бронза", 3, 8, 50))
        self.assertEqual(game.snapshot(0)["xp"], 20)            # looking again pays nothing
        fx = game.take_fx()
        self.assertEqual(len(fx), 1)
        self.assertEqual((fx[0]["type"], fx[0]["title"], fx[0]["tier"], fx[0]["xp"], fx[0]["desc"]),
                         ("achievement", "Страж", "bronze", 20, "Устройств найдено в сетях: 3"))
        self.assertEqual(self.events("achievement"), ["🏆 Страж · Бронза (+20 XP)"])

    def test_several_tiers_at_once_pay_each(self):
        game.snapshot(0)
        self.hosts(8)
        s = game.snapshot(0)
        self.assertEqual(s["xp"], 20 + 50)
        self.assertEqual([f["tier"] for f in game.take_fx()], ["bronze", "silver"])
        self.assertEqual(s["ach_got"], 2)

    def test_progress_towards_the_next_tier(self):
        self.hosts(5)
        w = self.ach(game.snapshot(0), "watchman")
        self.assertEqual((w["tier"], w["pct"], w["done"]), (1, 40, False))    # 5 of 3 → 8

    def test_finished_track(self):
        self.hosts(30, trusted=1)
        s = game.snapshot(0)
        w = self.ach(s, "watchman")
        self.assertEqual((w["tier"], w["done"], w["pct"], w["next_xp"], w["tier_id"], w["target"]), (4, True, 100, None, "legend", 30))
        self.assertEqual(self.ach(s, "roll")["tier"], 1)
        self.assertEqual(s["xp"], (20 + 50 + 120 + 300) + 20)

    def test_xp_is_kept_when_the_count_drops(self):
        self.hosts(3)
        game.snapshot(0)
        store.forget_hosts(mac=mac(0))
        self.assertEqual(game.snapshot(0)["xp"], 20)

    def test_tier_reached_a_second_time_does_not_pay_twice(self):
        # was a bug: when a counted value drops (a device is forgotten), the stored tier is lowered
        # with it, so reaching the same threshold again pays the bonus and shows the badge again:
        # forget a device → rescan → +20 XP, as many times as you like.
        self.hosts(3)
        game.snapshot(0)
        store.forget_hosts(mac=mac(0))
        game.snapshot(0)
        self.hosts(3)                                           # the same device is found again
        self.assertEqual(game.snapshot(0)["xp"], 20)
        self.assertEqual(len(self.events("achievement")), 1)

    def test_single_step_track_pays_like_gold(self):
        game.snapshot(0)
        game.award("band_5")                                    # +10
        s = game.snapshot(0)
        f = self.ach(s, "fivegig")
        self.assertEqual((f["tier"], f["tiers"], f["done"], f["tier_id"], f["tier_name"]), (1, 1, True, "gold", "Получено"))
        self.assertEqual(s["xp"], 10 + 120)
        self.assertEqual(self.events("achievement")[-1], "🏆 Пятигигагерцевый (+120 XP)")

    def test_survey_points_come_from_the_caller(self):
        s = game.snapshot(3)
        self.assertEqual((self.ach(s, "surveyor")["tier"], self.ach(s, "surveyor")["value"]), (2, 3))

    def test_networks_and_counters_feed_their_tracks(self):
        self.networks(10)
        for _ in range(5):
            game.award("audit")
        game.award("harden")
        s = game.snapshot(0)
        self.assertEqual([self.ach(s, k)["tier"] for k in ("cartographer", "auditor", "smith")], [1, 2, 1])

    def test_old_boolean_marks_still_count_once(self):
        self.patch_state(audited=True, hardened=True)
        s = game.snapshot(0)
        self.assertEqual([self.ach(s, k)["value"] for k in ("auditor", "smith")], [1, 1])

    def test_hours_on_watch(self):
        self.patch_state(started=time.time() - 7 * 3600)
        e = self.ach(game.snapshot(0), "elder")
        self.assertEqual((e["tier"], e["value"]), (2, 7.0))

    def test_secret_stays_a_riddle_until_earned(self):
        s = game.snapshot(0)
        shadow = next(x for x in s["secrets"] if x["key"] == "shadow")
        self.assertEqual((shadow["title"], shadow["icon"], shadow["unlocked"]), ("???", "❔", False))
        self.assertEqual(shadow["desc"], "Не всё, что молчит, отсутствует.")
        game.mark("hidden_seen")
        s = game.snapshot(0)
        shadow = next(x for x in s["secrets"] if x["key"] == "shadow")
        self.assertEqual((shadow["title"], shadow["unlocked"], shadow["desc"]), ("Тень в эфире", True, "Заметить скрытую сеть"))
        self.assertEqual((s["xp"], s["ach_got"]), (60, 1))
        self.assertEqual(game.snapshot(0)["xp"], 60)
        (fx,) = game.take_fx()
        self.assertEqual((fx["tier"], fx["xp"]), ("secret", 60))

    def test_secrets_with_counters(self):
        game.snapshot(0)
        for n in ("gw:a", "gw:b"):
            game.observe(net_id=n)
        game.observe(live=29)
        self.assertEqual(game.snapshot(0)["xp"], 0)
        game.observe(net_id="gw:c")
        game.observe(live=30)
        s = game.snapshot(0)
        self.assertEqual(s["xp"], 80 + 80)
        self.assertEqual({x["key"] for x in s["secrets"] if x["unlocked"]}, {"wanderer", "crowd"})

    def test_new_rank_is_announced_once_with_where_from(self):
        game.snapshot(0)                                        # seen at rank 1
        game.award("band_5")                                    # 10 + 120 for the badge → 130 XP
        s = game.snapshot(0)
        self.assertEqual(s["level"], 2)
        fx = game.take_fx()
        self.assertEqual([f["type"] for f in fx], ["achievement", "level_up"])
        up = fx[1]
        self.assertEqual((up["level"], up["norse"], up["title"], up["from"]), (2, "Karl", "Вольный бонд", "Новобранец"))
        self.assertIn("⚔ Новый чин: Karl — Вольный бонд", self.events("achievement"))
        game.snapshot(0)
        self.assertEqual(game.take_fx(), [])

    def test_first_look_at_a_high_rank_is_not_a_promotion(self):
        self.patch_state(xp=600)
        game.snapshot(0)
        self.assertEqual(game.take_fx(), [])
        self.assertEqual(game.load()["rank_seen"], 3)

    def test_old_save_catches_up_quietly_with_one_summary(self):
        store.set_state("game", {"xp": 0, "v": 0})
        self.hosts(8)
        s = game.snapshot(0)
        self.assertEqual(s["xp"], 70)
        (fx,) = game.take_fx()
        self.assertEqual((fx["type"], fx["xp"], len(fx["items"]), fx["level"]), ("catch_up", 70, 2, 1))
        self.assertEqual(game.load()["v"], game.VERSION)
        self.hosts(15)
        game.snapshot(0)
        self.assertEqual([f["type"] for f in game.take_fx()], ["achievement", "level_up"])   # from now on: one by one

    def test_old_save_with_nothing_to_catch_up(self):
        store.set_state("game", {"xp": 0, "v": 0})
        game.snapshot(0)
        self.assertEqual(game.take_fx(), [])
        self.assertEqual(game.load()["v"], game.VERSION)

    def test_effects_wait_until_taken_and_are_shown_once(self):
        game.snapshot(0)
        self.hosts(3)
        game.snapshot(0)
        game.mark("hidden_seen")
        game.snapshot(0)
        self.assertEqual([f["title"] for f in game.take_fx()], ["Страж", "Тень в эфире"])
        self.assertEqual(game.take_fx(), [])

    def test_mood_and_uptime(self):
        self.patch_state(started=time.time() - 500, last_activity=time.time() - 500, last_discovery_ts=0)
        s = game.snapshot(0)
        self.assertEqual((s["mood"], s["face"]), ("resting", game._FACES["resting"]))
        self.assertAlmostEqual(s["uptime"], 500, delta=5)


if __name__ == "__main__":
    unittest.main()

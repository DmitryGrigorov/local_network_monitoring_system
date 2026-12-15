"""Owner's settings: defaults, merge of what is saved, cleaning of what the UI sends, secrets.
python -m unittest discover -s tests"""
import copy
import gc
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from backend import settings, store  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.p = mock.patch.object(store, "_DB_PATH", os.path.join(self.tmp.name, "t.db"))
        self.p.start()
        store.init()
        self.defaults = copy.deepcopy(settings.DEFAULTS)

    def tearDown(self):
        self.assertEqual(settings.DEFAULTS, self.defaults)       # no test (and no code path) may edit the defaults
        self.p.stop()
        gc.collect()                      # sqlite handles are closed by the collector; Windows won't delete an open file
        self.tmp.cleanup()


class MergeTest(unittest.TestCase):
    def test_nested_dicts_merge_scalars_replace(self):
        base = {"a": {"x": 1, "y": 2}, "b": 1}
        out = settings._merge(base, {"a": {"y": 3, "z": 4}, "b": {"new": True}, "c": 5})
        self.assertIs(out, base)
        self.assertEqual(base, {"a": {"x": 1, "y": 3, "z": 4}, "b": {"new": True}, "c": 5})

    def test_dict_replaced_by_a_scalar(self):
        self.assertEqual(settings._merge({"a": {"x": 1}}, {"a": 0}), {"a": 0})


class LoadTest(Base):
    def test_nothing_saved_gives_the_defaults(self):
        self.assertEqual(settings.load(), settings.DEFAULTS)

    def test_default_values_the_app_relies_on(self):
        s = settings.load()
        self.assertFalse(s["tg"]["enabled"])                     # nothing leaves the PC until switched on
        self.assertFalse(s["router"]["enabled"])
        self.assertEqual(s["router"]["user"], "root")
        self.assertEqual((s["watch"]["enabled"], s["watch"]["interval"], s["watch"]["summary_hour"]), (True, 300, 8))
        self.assertFalse(s["rules"]["finds_wifi"])
        self.assertTrue(all(v for k, v in s["rules"].items() if k != "finds_wifi"))

    def test_result_is_a_copy(self):
        s = settings.load()
        s["rules"]["new_device"] = False
        s["watch"]["interval"] = 1
        self.assertTrue(settings.load()["rules"]["new_device"])
        self.assertEqual(settings.load()["watch"]["interval"], 300)

    def test_saved_values_override_and_new_defaults_fill_in(self):
        store.set_state("settings", {"watch": {"interval": 120}, "rules": {"pc": False}})    # saved by an older version
        s = settings.load()
        self.assertEqual((s["watch"]["interval"], s["watch"]["summary_hour"]), (120, 8))
        self.assertEqual((s["rules"]["pc"], s["rules"]["routing"]), (False, True))
        self.assertEqual(s["tg"], settings.DEFAULTS["tg"])

    def test_broken_saved_document_is_ignored(self):
        for junk in ("text", [1, 2], 5):
            store.set_state("settings", junk)
            self.assertEqual(settings.load(), settings.DEFAULTS)


class UpdateTest(Base):
    def test_partial_update_keeps_the_rest_and_is_saved(self):
        out = settings.update({"rules": {"new_device": False}})
        self.assertFalse(out["rules"]["new_device"])
        self.assertTrue(out["rules"]["risky_port"])
        self.assertFalse(settings.load()["rules"]["new_device"])
        settings.update({"watch": {"awake": False}})
        s = settings.load()
        self.assertEqual((s["rules"]["new_device"], s["watch"]["awake"]), (False, False))

    def test_empty_patch_changes_nothing(self):
        for patch in (None, {}, {"watch": "not a dict"}, {"watch": {}}):
            settings.update(patch)
            self.assertEqual(settings.load(), settings.DEFAULTS)

    def test_values_are_coerced_to_the_type_of_the_default(self):
        out = settings.update({"tg": {"enabled": 1, "chat_id": 42}, "watch": {"interval": "120", "enabled": 0},
                               "router": {"host": "  192.168.50.1  "}})
        self.assertIs(out["tg"]["enabled"], True)
        self.assertEqual(out["tg"]["chat_id"], "42")
        self.assertEqual(out["watch"]["interval"], 120)
        self.assertIs(out["watch"]["enabled"], False)
        self.assertEqual(out["router"]["host"], "192.168.50.1")

    def test_number_that_is_not_a_number_is_dropped(self):
        out = settings.update({"watch": {"interval": "скоро", "summary_hour": None, "awake": False}})
        self.assertEqual((out["watch"]["interval"], out["watch"]["summary_hour"], out["watch"]["awake"]), (300, 8, False))

    def test_text_is_cut_to_400_and_none_becomes_empty(self):
        out = settings.update({"watch": {"ignore": "x" * 500}, "router": {"host": None}})
        self.assertEqual(len(out["watch"]["ignore"]), 400)
        self.assertEqual(out["router"]["host"], "")

    def test_interval_limits(self):
        for given, want in ((59, 60), (60, 60), (3600, 3600), (99999, 3600), (-5, 60)):
            self.assertEqual(settings.update({"watch": {"interval": given}})["watch"]["interval"], want, given)

    def test_summary_hour_limits_and_off(self):
        for given, want in ((-1, -1), (-7, -1), (0, 0), (23, 23), (24, 23)):
            self.assertEqual(settings.update({"watch": {"summary_hour": given}})["watch"]["summary_hour"], want, given)

    def test_unknown_sections_and_keys_are_not_stored(self):
        settings.update({"evil": {"x": 1}, "tg": {"api_url": "http://tracker.example"}, "rules": {"made_up": True}})
        saved = store.get_state("settings")
        self.assertNotIn("evil", saved)
        self.assertNotIn("api_url", saved["tg"])
        self.assertNotIn("made_up", saved["rules"])


class SecretTest(Base):
    def test_no_token_by_default(self):
        self.assertEqual(settings.secret("tg", "token"), "")
        pub = settings.public()
        self.assertIs(pub["tg"]["token_set"], False)
        self.assertNotIn("token", pub["tg"])

    def test_update_returns_the_public_view(self):
        out = settings.update({"tg": {"token": "111:invented-token"}})
        self.assertNotIn("token", out["tg"])
        self.assertIs(out["tg"]["token_set"], True)
        self.assertNotIn("invented-token", str(out))

    def test_token_is_stored_protected_and_trimmed(self):
        settings.update({"tg": {"token": "  111:invented-token \n"}})
        self.assertNotIn("invented-token", str(store.get_state("settings")))
        self.assertEqual(settings.secret("tg", "token"), "111:invented-token")

    def test_new_token_replaces_the_old(self):
        settings.update({"tg": {"token": "111:first"}})
        settings.update({"tg": {"token": "222:second"}})
        self.assertEqual(settings.secret("tg", "token"), "222:second")

    def test_blank_token_keeps_the_saved_one(self):
        settings.update({"tg": {"token": "111:first"}})
        for blank in ("", "   ", None):
            settings.update({"tg": {"token": blank, "enabled": True}})
            self.assertEqual(settings.secret("tg", "token"), "111:first", repr(blank))

    def test_clear_flag_erases_and_wins_over_a_token_in_the_same_patch(self):
        settings.update({"tg": {"token": "111:first"}})
        out = settings.update({"tg": {"token": "222:second", "token_clear": True}})
        self.assertIs(out["tg"]["token_set"], False)
        self.assertEqual(settings.secret("tg", "token"), "")

    def test_clear_flag_is_not_stored(self):
        settings.update({"tg": {"token_clear": True}})
        self.assertNotIn("token_clear", store.get_state("settings")["tg"])

    def test_unreadable_blob_reads_as_no_token_but_still_set(self):
        store.set_state("settings", {"tg": {"token": "garbage-not-a-blob"}})
        self.assertEqual(settings.secret("tg", "token"), "")
        self.assertIs(settings.public()["tg"]["token_set"], True)


if __name__ == "__main__":
    unittest.main()

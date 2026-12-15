"""The English phrase table of the interface (web/i18n/en.js) and how the page loads it."""
import json
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CY = re.compile("[А-Яа-яЁё]")


def _table():
    with open(os.path.join(ROOT, "web", "i18n", "en.js"), encoding="utf-8") as f:
        text = f.read()
    return json.loads(text[text.index("{"):text.rindex("}") + 1])


class PhraseTableTest(unittest.TestCase):
    def test_keys_russian_values_english(self):
        table = _table()
        self.assertGreater(len(table), 1000)
        for ru, en in table.items():
            self.assertTrue(CY.search(ru), ru)
            self.assertTrue(en.strip(), ru)
            self.assertFalse(CY.search(en), f"{ru!r} -> {en!r}")

    def test_no_user_data_in_the_table(self):
        # device names and places come from the user and must stay as typed
        for name in ("Пылесос", "Рабочий ПК", "Колонка на кухне", "Камера в гараже"):
            self.assertNotIn(name, _table())

    def test_page_loads_translator_before_app(self):
        with open(os.path.join(ROOT, "web", "index.html"), encoding="utf-8") as f:
            html = f.read()
        a, b, c = (html.index(s) for s in ('src="/web/i18n/en.js"', 'src="/web/i18n.js"', 'src="/web/app.js"'))
        self.assertLess(a, b)
        self.assertLess(b, c)
        self.assertIn('data-lang="en"', html)
        self.assertIn('data-lang="ru"', html)


class ServerSideTest(unittest.TestCase):
    """Telegram, the journal file and CSV follow the interface language (settings ui.lang)."""

    def setUp(self):
        from backend import i18n, settings
        self.i18n, self.settings = i18n, settings
        self._load = settings.load
        self.lang = "ru"
        settings.load = lambda: {"ui": {"lang": self.lang}}

    def tearDown(self):
        self.settings.load = self._load

    def test_russian_by_default_untouched(self):
        text = "🔴 Секция Work: нет ни одного живого пути"
        self.assertEqual(self.i18n.tr(text), text)

    def test_english_uses_the_page_table_and_units(self):
        self.lang = "en"
        out = self.i18n.tr("🔴 Секция Work: нет ни одного живого пути — сайты этой секции не открываются · 88 мс · 2 ГБ")
        self.assertEqual(out, "🔴 Section Work: no live paths at all — sites in this section do not open · 88 ms · 2 GB")
        self.assertEqual(self.i18n.tr("Этот компьютер подключён к «Home»"), "This computer is connected to \u201cHome\u201d")

    def test_non_text_passes_through(self):
        self.lang = "en"
        for v in (None, "", 5, "node-b 88"):
            self.assertEqual(self.i18n.tr(v), v)

    def test_journal_line_in_english(self):
        import tempfile
        from backend import journal
        self.lang = "en"
        with tempfile.TemporaryDirectory() as d:
            journal.write(d, "ДОЗОР", "bad", "Опасные открытые порты: TV")
            with open(journal.path_for(d), encoding="utf-8") as f:
                line = f.read()
        self.assertIn("| WATCH   | bad | Dangerous open ports: TV", line)

    def test_setting_accepts_only_known_languages(self):
        self.settings.load = self._load
        clean = self.settings._clean({"ui": {"lang": "en"}})
        self.assertEqual(clean, {"ui": {"lang": "en"}})


if __name__ == "__main__":
    unittest.main()

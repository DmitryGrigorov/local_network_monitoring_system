"""The English phrase table of the interface (web/i18n/en.js) and how the page loads it."""
import json
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CY = re.compile("[А-Яа-яЁё]")


def _table():
    text = open(os.path.join(ROOT, "web", "i18n", "en.js"), encoding="utf-8").read()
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
        html = open(os.path.join(ROOT, "web", "index.html"), encoding="utf-8").read()
        a, b, c = (html.index(s) for s in ('src="/web/i18n/en.js"', 'src="/web/i18n.js"', 'src="/web/app.js"'))
        self.assertLess(a, b)
        self.assertLess(b, c)
        self.assertIn('data-lang="en"', html)
        self.assertIn('data-lang="ru"', html)


if __name__ == "__main__":
    unittest.main()

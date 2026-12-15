"""Language of what leaves the page: Telegram messages, the journal file, CSV exports.

The app's own text is Russian. When the interface is switched to English (settings ui.lang, set by
the RU/EN switch), outgoing text goes through the same phrase table as the page, web/i18n/en.js, and
the same rules as web/i18n.js: phrases longest first, then numbers with units. Text that reaches the
page is translated there, so the server only translates what the page never sees.
"""
import json
import os
import re
import threading

CY = "А-Яа-яЁё"
_HAS_CY = re.compile(f"[{CY}]")
_TABLE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "web", "i18n", "en.js")
_lock = threading.Lock()
_state = {"phrase": None, "map": None, "low": None}

_NB = f"(?![{CY}])"
_NA = f"(?<![{CY}])"
_UNITS = [(re.compile(a), b) for a, b in [
    (rf"(\d)\s?мс{_NB}", r"\1 ms"), (rf"(\d)\s?мин{_NB}", r"\1 min"), (rf"(\d)\s?ч{_NB}", r"\1 h"),
    (rf"(\d)\s?дн{_NB}", r"\1 d"), (rf"(\d)\s?д{_NB}", r"\1 d"), (rf"(\d)\s?с{_NB}", r"\1 s"),
    (rf"(\d)\s?м{_NB}", r"\1 min"),
    (rf"(\d)\s?ТБ{_NB}", r"\1 TB"), (rf"(\d)\s?ГБ{_NB}", r"\1 GB"), (rf"(\d)\s?МБ{_NB}", r"\1 MB"),
    (rf"(\d)\s?КБ{_NB}", r"\1 KB"), (rf"(\d)\s?Б{_NB}", r"\1 B"),
    (r"(\d)\s?обр\.", r"\1 calls"), (rf"{_NA}назад{_NB}", "ago"),
    (r"(\d)\s+из\s+(\d)", r"\1 of \2"), (rf"{_NA}из\s+(\d)", r"of \1"), (rf"{_NA}за\s+(\d)", r"in \1"),
    (rf"{_NA}с\s+(?=\d)", "since "), (rf"{_NA}и\s+(?=\d)", "and "), (rf"{_NA}в\s+(?=\d)", "at "),
]]


def table():
    """{Russian phrase: English} from web/i18n/en.js."""
    try:
        with open(_TABLE, encoding="utf-8") as f:
            text = f.read()
        return json.loads(text[text.index("{"):text.rindex("}") + 1])
    except (OSError, ValueError):
        return {}


def _build():
    src = table()
    keys = [k for k in src if len(k) >= 2 and src[k]]
    low = {}
    for k in keys:
        low.setdefault(k.lower(), src[k])
    keys.sort(key=len, reverse=True)
    phrase = re.compile(f"{_NA}(?:" + "|".join(map(re.escape, keys)) + f"){_NB}", re.I) if keys else None
    _state.update(phrase=phrase, map=src, low=low)


def _look(m):
    s = m.group(0)
    if s in _state["map"]:
        return _state["map"][s]
    v = _state["low"].get(s.lower())
    if v is None:
        return s
    return (v[:1].upper() if s[:1] != s[:1].lower() else v[:1].lower()) + v[1:]


def lang():
    """'en' or 'ru' — the language the interface was last switched to (Russian until then)."""
    from . import settings          # here, not at the top: settings → store → journal → i18n
    try:
        return "en" if settings.load().get("ui", {}).get("lang") == "en" else "ru"
    except Exception:
        return "ru"


def tr(text, to=None):
    """Russian text in the interface language (or `to`)."""
    if not isinstance(text, str) or not text or (to or lang()) != "en" or not _HAS_CY.search(text):
        return text
    with _lock:
        if _state["phrase"] is None:
            _build()
    out = _state["phrase"].sub(_look, text) if _state["phrase"] else text
    if _HAS_CY.search(out):
        for rx, to_ in _UNITS:
            out = rx.sub(to_, out)
    return out.replace("«", "“").replace("»", "”")

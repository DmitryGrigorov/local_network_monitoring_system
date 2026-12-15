"""Telegram notifications — the only thing in Network Monitoring System that talks to the internet, and only when
the owner switched it on in settings.

Uses sendMessage alone. It never calls getUpdates / setMyCommands, so the bot may be the same one
the router or another service already uses: sending does not interfere with their polling.
"""

import json
import queue
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from . import i18n, settings, store

API = "https://api.telegram.org/bot{token}/{method}"
_q = queue.Queue(maxsize=200)
_worker = None
_last_error = {"text": None, "ts": 0.0}


def _post(token, method, params, timeout=15):
    data = urllib.parse.urlencode(params).encode()
    req = urllib.request.Request(API.format(token=token, method=method), data=data)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        try:
            body = json.loads(e.read().decode("utf-8", "replace"))
        except Exception:
            body = {"ok": False, "description": f"HTTP {e.code}"}
    except Exception as e:
        # the URL holds the token: report the kind of failure, never the exception text with the URL
        return False, f"нет связи с api.telegram.org ({type(e).__name__})"
    if body.get("ok"):
        return True, None
    return False, str(body.get("description") or "Telegram отказал")[:200]


def split(text, limit=3800):
    """Telegram takes 4096 chars; cut on line breaks, never inside a line."""
    parts, cur = [], ""
    for line in text.splitlines():
        line = line[:limit]
        if cur and len(cur) + len(line) + 1 > limit:
            parts.append(cur)
            cur = ""
        cur = f"{cur}\n{line}" if cur else line
    if cur:
        parts.append(cur)
    return parts


def send_now(text):
    """Synchronous send; (ok, error). Used by the «проверить» button and the worker."""
    s = settings.load()["tg"]
    token = settings.secret("tg", "token")
    if not token or not s.get("chat_id"):
        return False, "не задан токен бота или chat_id"
    for part in split(i18n.tr(text)):
        ok, err = _post(token, "sendMessage", {"chat_id": s["chat_id"], "text": part,
                                               "disable_web_page_preview": "true"})
        if not ok:
            return False, err
    return True, None


def _run():
    while True:
        text = _q.get()
        ok, err = send_now(text)
        if not ok and (err != _last_error["text"] or time.time() - _last_error["ts"] > 3600):
            _last_error.update(text=err, ts=time.time())     # the same failure — once an hour in the log
            store.add_event("error", f"Telegram: {err}")
        time.sleep(1.1)                                       # не чаще ~1 сообщения в секунду


def send(text):
    """Queue a message if Telegram is enabled. Never blocks a scanner thread."""
    global _worker
    if not settings.load()["tg"].get("enabled"):
        return False
    if _worker is None or not _worker.is_alive():
        _worker = threading.Thread(target=_run, daemon=True, name="tg")
        _worker.start()
    try:
        _q.put_nowait(text)
        return True
    except queue.Full:
        return False


def alert(rule, text, mac=None):
    """An alert of a given rule: always into the log; into Telegram unless the rule is off
    or the device is muted by its own rule. Returns True if the rule is on."""
    s = settings.load()
    if not s["rules"].get(rule, True):
        return False
    store.add_event("alert", text)
    from . import history
    history.record_alert(text)
    if mac:
        h = store.get_host(mac)
        if h and h.get("rule") == "mute":
            return True
    send("🛡 Network Monitoring System\n" + text)
    return True

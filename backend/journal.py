"""Plain-text journal on this computer: data/journal/YYYY-MM-DD.log, one line per record.

The database keeps the same events, but a file can be opened in any editor, tailed, or read after
Bjorn has stopped — it is what is left on the PC after a day unattended. Lines:

    2026-02-01 09:40:12 | СОБЫТИЕ | alert  | 🔴 ...
    2026-02-01 09:40:12 | ДОЗОР   | bad    | Интернет напрямую: ...
    2026-02-01 09:40:14 | ТАЙМИНГ | круг 12 за 14.2 с · роутер 2 мс · ...

Nothing here leaves the computer; the folder sits in data/, which git ignores. Writing never raises:
a full disk must not stop the watch.
"""

import os
import threading
import time

from . import i18n

_lock = threading.Lock()
KEEP_DAYS = 60
_cleaned = {"day": None}


def folder(data_dir):
    return os.path.join(data_dir, "journal")


def path_for(data_dir, ts=None):
    return os.path.join(folder(data_dir), time.strftime("%Y-%m-%d", time.localtime(ts or time.time())) + ".log")


def _flat(text):
    return " / ".join(p.strip() for p in str(text).splitlines() if p.strip())


def _cleanup(d, day):
    if _cleaned["day"] == day:
        return
    _cleaned["day"] = day
    limit = time.strftime("%Y-%m-%d", time.localtime(time.time() - KEEP_DAYS * 86400))
    for name in os.listdir(d):
        if name.endswith(".log") and name[:-4] < limit:
            try:
                os.remove(os.path.join(d, name))
            except OSError:
                pass


def write(data_dir, kind, *fields, ts=None):
    """Append one line. kind: СОБЫТИЕ | ДОЗОР | ТАЙМИНГ | СЛУЖБА."""
    ts = ts or time.time()
    try:
        d = folder(data_dir)
        to = i18n.lang()
        line = " | ".join([time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)), f"{i18n.tr(kind, to):<7}"]
                          + [i18n.tr(_flat(f), to) for f in fields]) + "\n"
        with _lock:
            os.makedirs(d, exist_ok=True)
            p = path_for(data_dir, ts)
            new = not os.path.exists(p)
            with open(p, "a", encoding="utf-8") as f:
                f.write(line)
            if new:
                if os.name != "nt":
                    try:
                        os.chmod(p, 0o600)
                    except OSError:
                        pass
                _cleanup(d, os.path.basename(p)[:-4])
        return True
    except Exception:
        return False


def tail(data_dir, lines=200):
    """Last lines of today's file (and of yesterday's, if today's is short) — for the UI."""
    out = []
    now = time.time()
    for ts in (now, now - 86400):
        try:
            with open(path_for(data_dir, ts), encoding="utf-8") as f:
                out = f.read().splitlines() + out
        except OSError:
            pass
        if len(out) >= lines:
            break
    return out[-lines:]

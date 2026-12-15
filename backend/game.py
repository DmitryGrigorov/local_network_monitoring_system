"""The Bjorn 'Tamagotchi' layer.

A little Viking that earns XP and climbs a ladder of ranks as you map the airwaves around
your property. Achievements come in tracks with tiers (bronze → silver → gold → legend),
each tier pays XP, and a few secret ones stay hidden until earned.
Pure cosmetics on top of the scanner.
"""

import functools
import threading
import time

from . import store

_glock = threading.RLock()   # scanner threads and web requests read-modify-write the same state


def _locked(fn):
    @functools.wraps(fn)
    def wrap(*a, **kw):
        with _glock:
            return fn(*a, **kw)
    return wrap

VERSION = 2

# The ladder: (rune, old-norse title, russian title, XP to reach, flavour line)
RANKS = [
    ("ᚠ", "Þræll",     "Новобранец",          0,     "Только взял в руки антенну. Эфир шумит, но ты слушаешь."),
    ("ᚢ", "Karl",      "Вольный бонд",        100,   "Свой двор, свой роутер — и уже интерес, что за забором."),
    ("ᚦ", "Bóndi",     "Следопыт",            250,   "Отличаешь 2,4 от 5 ГГц на слух. Почти."),
    ("ᚨ", "Dreng",     "Разведчик",           500,   "Знаешь каждую точку в округе и где она громче всего."),
    ("ᚱ", "Skáld",     "Скальд эфира",        900,   "О твоих картах покрытия слагают висы."),
    ("ᚲ", "Hirðmaðr",  "Дружинник",           1500,  "Каждое устройство в доме на счету и под присмотром."),
    ("ᚷ", "Berserkr",  "Берсерк",             2400,  "Открытый порт? Не в твоей сети."),
    ("ᚹ", "Úlfheðinn", "Волчья шкура",        3600,  "Чуешь новое устройство раньше, чем оно получит адрес."),
    ("ᚺ", "Hersir",    "Херсир",              5200,  "Ведёшь дозор, как херсир ведёт хирд."),
    ("ᚾ", "Jarl",      "Ярл",                 7500,  "Эфир твоих земель подчиняется твоему слову."),
    ("ᛁ", "Konungr",   "Конунг эфира",        11000, "Ни одна сеть в округе не ускользнёт от твоего взгляда."),
    ("ᛟ", "Valhöll",   "Избранник Вальхаллы", 16000, "Скальды поют о тебе. Дальше — только легенды."),
]

XP = {
    "new_ap": 25,       # a BSSID never seen before
    "new_ssid": 15,     # a network name never seen before
    "new_host": 20,     # a new device on the LAN
    "scan": 2,          # just for keeping watch
    "new_location": 10, # a new survey point
    "band_5": 10,       # first time a 5 GHz AP shows up
    "audit": 15,        # open-port check of own devices
    "harden": 30,       # a risky open port disappeared after the owner fixed it
}

TIERS = [("bronze", "Бронза", 20), ("silver", "Серебро", 50), ("gold", "Золото", 120), ("legend", "Легенда", 300)]

# Tracks: key, icon, title, what is counted, stat key, tier thresholds (1–4 of them)
TRACKS = [
    ("cartographer", "🗺", "Картограф",        "Уникальных точек доступа",     "networks",  [10, 25, 50, 100]),
    ("surveyor",     "📍", "Землемер",          "Точек съёмки на участке",      "locations", [1, 3, 6, 10]),
    ("watchman",     "🛡", "Страж",             "Устройств найдено в сетях",    "hosts",     [3, 8, 15, 30]),
    ("roll",         "📜", "Перепись дружины",  "Устройств отмечено «своё»",    "trusted",   [1, 5, 10, 20]),
    ("auditor",      "🔍", "Ревизор",           "Проверок открытых портов",     "audits",    [1, 5, 15, 40]),
    ("smith",        "⚒", "Кузнец щитов",      "Закрыто опасных портов",       "hardened",  [1, 3, 7, 15]),
    ("vigil",        "🔥", "Неусыпный дозор",   "Сканов эфира",                 "scans",     [100, 1000, 5000, 20000]),
    ("elder",        "⏳", "Старожил",          "Часов в дозоре",               "hours",     [1, 6, 24, 100]),
    ("fivegig",      "⚡", "Пятигигагерцевый",  "Поймать сеть 5 ГГц",           "seen_5ghz", [1]),
]

# Secret achievements: shown as «???» with a riddle until earned
SECRETS = [
    ("shadow",   "👁", "Тень в эфире",     "Заметить скрытую сеть",                    "Не всё, что молчит, отсутствует.",
     lambda s: s["hidden_seen"], 60),
    ("owl",      "🦉", "Полуночник",       "Сканировать эфир между полуночью и 4 утра", "Совы тоже слушают эфир.",
     lambda s: s["night_owl"], 60),
    ("clean",    "✨", "Чистая сталь",     "Ни одного опасного порта у 3+ устройств",   "Щит без единой бреши.",
     lambda s: s["clean_audit"], 120),
    ("wanderer", "🧭", "Странник",          "Побывать в 3 разных сетях",               "Дорога ведёт через чужие роутеры.",
     lambda s: s["nets_seen"] >= 3, 80),
    ("crowd",    "🐝", "Улей",             "Услышать 30 точек в одном скане",          "Эфир гудит, как пчелиный рой.",
     lambda s: s["max_live"] >= 30, 80),
]

_FACES = {
    "hunting": "(ง •̀_•́)ง",
    "excited": "\\(^Д^)/",
    "resting": "(－_－) zzZ",
    "idle":    "(•_•)",
}


def rank_index(xp):
    i = 0
    for n, r in enumerate(RANKS):
        if xp >= r[3]:
            i = n
    return i


def _default_state():
    return {
        "xp": 0,
        "unlocked": [],          # legacy (v1) achievement keys
        "tiers": {},             # track key -> tiers earned (0..4)
        "secrets": [],
        "counts": {},            # kind -> how many times awarded
        "flags": {},             # hidden_seen, night_owl, clean_audit
        "nets": [],              # network ids seen (for «Странник»)
        "max_live": 0,
        "seen_5ghz": False,
        "started": time.time(),
        "last_activity": time.time(),
        "last_discovery_ts": 0,
        "rank_seen": None,
        "fx": [],                # one-shot UI effects: achievement / level_up
        "v": 0,
    }


def load():
    s = store.get_state("game")
    if not s:
        s = _default_state()
        s["v"] = VERSION
        store.set_state("game", s)
    for k, v in _default_state().items():
        s.setdefault(k, v)
    return s


def save(s):
    store.set_state("game", s)


@_locked
def award(kind, detail=""):
    """Grant XP for an event and log it."""
    s = load()
    pts = XP.get(kind, 0)
    s["xp"] += pts
    s["counts"][kind] = s["counts"].get(kind, 0) + 1
    s["last_activity"] = time.time()
    if kind in ("new_ap", "new_ssid", "new_host", "new_location"):
        s["last_discovery_ts"] = time.time()
    if kind == "band_5":
        s["seen_5ghz"] = True
    if kind == "scan" and time.localtime().tm_hour < 4:
        s["flags"]["night_owl"] = True
    save(s)
    if pts and kind != "scan":
        store.add_event("xp", f"+{pts} XP \u00b7 {detail}")
    return pts


@_locked
def mark(flag, value=True):
    """Set a flag a secret achievement listens to."""
    s = load()
    if s["flags"].get(flag) != value:
        s["flags"][flag] = value
        save(s)


@_locked
def observe(net_id=None, live=None):
    """Scanner facts that are not XP events: the network we are on, how many APs are audible."""
    s = load()
    changed = False
    if net_id and net_id not in s["nets"]:
        s["nets"].append(net_id)
        changed = True
    if live is not None and live > s.get("max_live", 0):
        s["max_live"] = live
        changed = True
    if changed:
        save(s)


def _mood(s):
    now = time.time()
    since_disc = now - s.get("last_discovery_ts", 0)
    since_act = now - s.get("last_activity", 0)
    if since_disc < 8:
        return "excited"
    if since_act < 12:
        return "hunting"
    if since_act > 120:
        return "resting"
    return "idle"


def _stats(s, locations_count):
    hosts = store.all_hosts()
    c = s["counts"]
    return {
        "networks": store.count_networks(),
        "hosts": len(hosts),
        "trusted": sum(1 for h in hosts if h["trusted"]),
        "locations": locations_count,
        "audits": c.get("audit", 0) or (1 if s.get("audited") else 0),
        "hardened": c.get("harden", 0) or (1 if s.get("hardened") else 0),
        "scans": c.get("scan", 0),
        "hours": (time.time() - s.get("started", time.time())) / 3600,
        "seen_5ghz": 1 if s.get("seen_5ghz") else 0,
        "hidden_seen": bool(s["flags"].get("hidden_seen")),
        "night_owl": bool(s["flags"].get("night_owl")),
        "clean_audit": bool(s["flags"].get("clean_audit")),
        "nets_seen": len(s.get("nets", [])),
        "max_live": s.get("max_live", 0),
    }


def _tier_of(value, thresholds):
    return sum(1 for t in thresholds if value >= t)


@_locked
def snapshot(locations_count):
    """Full game view for the UI; unlocks newly earned tiers/secrets and queues their effects."""
    s = load()
    st = _stats(s, locations_count)
    fx = []
    silent = s.get("v", 0) < VERSION      # first run of the new ladder: catch up quietly, one summary
    caught_up = []
    changed = False

    for key, icon, title, _what, stat, th in TRACKS:
        have = s["tiers"].get(key, 0)
        now = _tier_of(st[stat], th)
        for t in range(have, now):
            tid, tname, bonus = TIERS[t] if len(th) > 1 else TIERS[2]
            s["xp"] += bonus
            label = f"{title} · {tname}" if len(th) > 1 else title
            store.add_event("achievement", f"\U0001F3C6 {label} (+{bonus} XP)")
            (caught_up if silent else fx).append(
                {"type": "achievement", "icon": icon, "title": title, "tier": tid, "tier_name": tname,
                 "desc": f"{_what}: {th[t]}" if len(th) > 1 else _what, "xp": bonus})
        if now > have:                    # a tier once earned stays: a count that dropped and came back pays nothing again
            s["tiers"][key] = now
            changed = True

    for key, icon, title, desc, _hint, cond, bonus in SECRETS:
        if key not in s["secrets"] and cond(st):
            s["secrets"].append(key)
            s["xp"] += bonus
            store.add_event("achievement", f"\U0001F3C6 Тайный значок: {title} (+{bonus} XP)")
            (caught_up if silent else fx).append(
                {"type": "achievement", "icon": icon, "title": title, "tier": "secret",
                 "tier_name": "Тайная", "desc": desc, "xp": bonus})
            changed = True

    level = rank_index(s["xp"])
    if s.get("rank_seen") is None:
        s["rank_seen"] = level
        changed = True
    elif level > s["rank_seen"]:
        r = RANKS[level]
        fx.append({"type": "level_up", "level": level + 1, "rune": r[0], "norse": r[1], "title": r[2],
                   "flavor": r[4], "from": RANKS[s["rank_seen"]][2]})
        store.add_event("achievement", f"⚔ Новый чин: {r[1]} — {r[2]}")
        s["rank_seen"] = level
        changed = True

    if silent:
        s["v"] = VERSION
        changed = True
        if caught_up:
            fx.insert(0, {"type": "catch_up", "items": caught_up,
                          "xp": sum(i["xp"] for i in caught_up),
                          "title": RANKS[level][2], "rune": RANKS[level][0], "level": level + 1})
    if fx:
        s["fx"] = (s.get("fx") or []) + fx
        changed = True
    if changed:
        save(s)

    cur = RANKS[level]
    nxt = RANKS[level + 1] if level + 1 < len(RANKS) else None
    floor, ceil = cur[3], (nxt[3] if nxt else cur[3])
    into, span = s["xp"] - floor, max(1, ceil - floor)
    mood = _mood(s)

    achievements = []
    for key, icon, title, what, stat, th in TRACKS:
        tier = s["tiers"].get(key, 0)
        value = st[stat]
        target = th[tier] if tier < len(th) else th[-1]
        prev = th[tier - 1] if tier > 0 else 0
        achievements.append({
            "key": key, "icon": icon, "title": title, "what": what,
            "tier": tier, "tiers": len(th), "thresholds": th,
            "tier_id": (TIERS[tier - 1][0] if len(th) > 1 else "gold") if tier else None,
            "tier_name": (TIERS[tier - 1][1] if len(th) > 1 else "Получено") if tier else None,
            "value": int(value) if stat != "hours" else round(value, 1),
            "target": target, "done": tier >= len(th),
            "pct": 100 if tier >= len(th) else
            max(0, min(100, round(100 * (value - prev) / max(1e-9, target - prev)))),
            "next_xp": None if tier >= len(th) else (TIERS[tier][2] if len(th) > 1 else TIERS[2][2]),
        })
    secrets = [{"key": k, "icon": i if k in s["secrets"] else "❔",
                "title": t if k in s["secrets"] else "???",
                "desc": d if k in s["secrets"] else h,
                "unlocked": k in s["secrets"], "xp": b}
               for (k, i, t, d, h, _c, b) in SECRETS]
    total = sum(len(t[5]) for t in TRACKS) + len(SECRETS)
    got = sum(s["tiers"].get(t[0], 0) for t in TRACKS) + len(s["secrets"])

    return {
        "xp": s["xp"],
        "level": level + 1,
        "levels": len(RANKS),
        "rank": f"{cur[1]} \u2014 {cur[2]}",
        "rune": cur[0],
        "mood": mood,
        "face": _FACES[mood],
        "progress": {"into": into, "span": span, "to_next": max(0, ceil - s["xp"]) if nxt else 0,
                     "pct": 100 if not nxt else min(100, round(100 * into / span))},
        "uptime": int(time.time() - s.get("started", time.time())),
        "ladder": [{"rune": r[0], "norse": r[1], "title": r[2], "xp": r[3], "flavor": r[4],
                    "state": "done" if i < level else ("current" if i == level else "locked")}
                   for i, r in enumerate(RANKS)],
        "achievements": achievements,
        "secrets": secrets,
        "ach_total": total,
        "ach_got": got,
        # legacy field for older UI code: titles of just-earned achievements
        "just_unlocked": [],
    }


@_locked
def take_fx():
    """Pop queued one-shot effects (the page shows each exactly once)."""
    s = load()
    fx = s.get("fx") or []
    if fx:
        s["fx"] = []
        save(s)
    return fx

"""Surveillance analysis: which device talks to which server, how regularly, how much it sends, and
how suspicious that is — with the reasons spelled out.

Works only on what this computer has already collected (store.contacts: one row per minute, device and
server, filled by traffic.fold) and on the built-in knowledge base (trackers.py). Nothing is sent
anywhere; results are computed on request and shown only in the local UI.

What it adds to the router's own beacon report:
  * a beacon is recognised even when its interval «breathes» (jitter), not only when it is even;
  * every device has a baseline: a server it has never called before is new FOR IT;
  * a server that only one device in the house calls is rarer than one everybody calls;
  * what goes up is judged by the size of one contact and by steady upstream (voice / video);
  * everything is folded into one score, so the list can be read from the top.

Limits, stated in the UI too: Bjorn looks once a minute, so a connection that opened and closed
between two looks is missed; the content is encrypted and never seen — «что уходит» is a guess.
"""

import time
from statistics import median

from . import classify, store, trackers

NIGHT = range(1, 6)            # local hours when people usually sleep
MIN_CONTACTS = 6               # fewer contacts than this is not a rhythm yet
# Devices that have no business streaming up. A device of unknown type is NOT here: right after a start
# names are not loaded yet, and a computer without a name must not be accused of filming.
QUIET_KINDS = {"speaker", "camera", "tv", "iot", "vacuum"}
STEP = 60                      # Bjorn looks once a minute: a «period» of one step is just «present in every look»
STREAM_UP = 60_000             # bytes up in a minute that count as a noticeable upstream
_cache = {}                    # days -> (ts, report); dropped when a mark changes


def periodicity(times):
    """times: epoch seconds of separate contacts → {period, jitter, n, regular} or None.
    The period is the median gap; jitter is the median deviation from it relative to the period.
    Gaps much longer than the period (the computer was off, the device was away) are left out
    of the jitter: they say nothing about the rhythm."""
    ts = sorted(set(int(t) for t in times))
    if len(ts) < MIN_CONTACTS:
        return None
    gaps = [b - a for a, b in zip(ts, ts[1:])]
    med = median(gaps)
    if med <= 0:
        return None
    core = [g for g in gaps if g <= 3 * med] or gaps
    med = median(core)
    mad = median(abs(g - med) for g in core)
    jitter = mad / med
    share = len(core) / len(gaps)                    # how much of the record follows the rhythm
    # A rhythm needs time to show: six minutes of browsing also give even one-minute gaps. A period equal to
    # the sampling step must hold for 45 minutes almost without a break; longer periods — for half an hour.
    lasted = sum(core)
    if med <= STEP:
        long_enough = lasted >= 2700 and share >= 0.8
    else:
        long_enough = lasted >= max(1800, 5 * med)
    regular = jitter <= 0.35 and share >= 0.6 and len(core) >= MIN_CONTACTS - 1 and long_enough
    return {"period": med, "jitter": round(jitter, 2), "n": len(ts), "regular": regular}


def period_text(sec):
    m = max(1, round(sec / 60))
    if m < 60:
        return f"раз в {m} мин"
    h, mm = divmod(m, 60)
    return f"раз в {h} ч" + (f" {mm} мин" if mm else "")


def longest_stream(points):
    """points: [(ts, up)] per minute → (minutes, average up per minute) of the longest run of
    consecutive minutes with a noticeable upstream (≥ 60 KB a minute)."""
    best, run, total, prev = (0, 0), 0, 0, None
    for ts, up in sorted(points):
        if up >= STREAM_UP and prev is not None and ts - prev <= 120:
            run += 1
            total += up
        elif up >= STREAM_UP:
            run, total = 1, up
        else:
            run, total = 0, 0
        prev = ts
        if run > best[0]:
            best = (run, total // run)
    return best


def score(f):
    """f — one finding (see findings()) → (points 0..100, [reasons]). Additive and explainable."""
    pts, why = 0, []
    kb, mark = f.get("kb"), f.get("mark")
    if kb and not kb.get("sure", True):
        pts += 10 + (25 if kb["risk"] >= 2 else 0)
        why.append(f"предположительно {kb['company']} ({kb['title'].lower()}) — владелец сервера не проверен")
    elif kb:
        add = {0: -30, 1: 0, 2: 25, 3: 60}[kb["risk"]]
        pts += add
        if add > 0:
            why.append(f"{kb['company']}: {kb['title'].lower()}")
        elif add < 0:
            why.append(f"служебный адрес ({kb['title'].lower()}) — обычно безобиден")
        else:
            why.append(f"{kb['company']}: {kb['title'].lower()} — обычная служба приложения")
    elif f.get("bare_ip") and not f.get("mark"):
        pts += 25
        why.append("обращение по голому IP-адресу без имени — так не делают обычные приложения")
    else:
        pts += 10
        why.append("сервер не опознан: его нет в базе известных служб")
    p = f.get("rhythm")
    if p and p["regular"]:
        pts += 20
        tail = f", интервал плавает на {int(p['jitter'] * 100)}%" if p["jitter"] >= 0.1 else ""
        why.append(f"маячок: {period_text(p['period'])}, {p['n']} раз{tail} — так работает программа, а не человек")
    if f.get("new_for_device"):
        pts += 15
        why.append("новый адрес для этого устройства: раньше оно сюда не ходило")
    if f.get("only_device") and f.get("devices_total", 0) >= 3:
        pts += 10
        why.append("в доме сюда ходит только это устройство")
    if f.get("night_share", 0) >= 0.5 and f.get("contacts", 0) >= MIN_CONTACTS:
        pts += 10
        why.append(f"{int(f['night_share'] * 100)}% обращений — ночью (01:00–06:00), когда устройством не пользуются")
    sh = f.get("shape")
    if sh and sh[0] == "upload":
        pts += 20
        why.append(sh[1])
    st = f.get("stream")
    if st:
        quiet = f.get("device_type") in QUIET_KINDS
        pts += 35 if quiet else 15
        why.append(st[1] + (" — а это устройство само ничего снимать и записывать не должно" if quiet
                            else " (для компьютера или телефона это может быть и обычная выгрузка: журналы, синхронизация, звонок)"))
    if mark == "ok":
        pts -= 60
        why.append("ты пометил этот адрес как свой")
    elif mark == "watch":
        why.append("ты поставил этот адрес под наблюдение")
    return max(0, min(100, pts)), why


def level(points):
    return "high" if points >= 60 else ("medium" if points >= 35 else "low")


def _aggregate(rows):
    """Per-minute rows → the same shape the store computes in SQL (used when rows are given directly)."""
    groups, looks = {}, set()
    for r in rows:
        looks.add(r["ts"])
        g = groups.setdefault((r["ip"], r["host"]), {"ip": r["ip"], "host": r["host"], "contacts": 0, "minutes": 0, "up": 0,
                                                     "down": 0, "night": 0, "first": r["ts"], "last": r["ts"],
                                                     "times": [], "points": []})
        if r["n"]:
            g["times"].append(r["ts"])
            g["minutes"] += 1
            g["contacts"] += r["n"]
            if time.localtime(r["ts"]).tm_hour in NIGHT:
                g["night"] += r["n"]
        if r["up"] >= STREAM_UP:
            g["points"].append((r["ts"], r["up"]))
        g["up"] += r["up"]
        g["down"] += r["down"]
        g["first"], g["last"] = min(g["first"], r["ts"]), max(g["last"], r["ts"])
    span = {"looks": len(looks), "first": min(looks) if looks else None, "last": max(looks) if looks else None}
    return list(groups.values()), span


def _load(since):
    """The period's totals from the local store: sums by SQL, minute lists only where they are needed."""
    summary, span = store.contacts_summary(since)
    times = store.contacts_times(since, MIN_CONTACTS)
    ups = store.contacts_upstream(since, STREAM_UP)
    for g in summary:
        k = (g["ip"], g["host"])
        g["times"], g["points"] = times.get(k, []), ups.get(k, [])
    return summary, span


def forget_cache():
    _cache.clear()


def report(days=1, names=None, own=None, max_age=50):
    """findings() for the UI, cached for under a minute: the record changes once a minute anyway."""
    hit = _cache.get(days)
    if hit and time.time() - hit[0] < max_age:
        return hit[1]
    rep = findings(days, names, own=own)
    _cache[days] = (time.time(), rep)
    return rep


def findings(days=1, names=None, now=None, rows=None, seen=None, marks=None, own=None):
    """→ {items:[…], devices, hosts, since, minutes, counts}. names: {ip: device name}.
    own: predicate(ip) — only these addresses are devices of the home network; the rest is dropped
    BEFORE anything is counted. rows / seen / marks may be given directly (tests); otherwise the store is read."""
    now = now or time.time()
    since = now - days * 86400
    names = names or {}
    summary, span = _aggregate(rows) if rows is not None else _load(since)
    if own:
        summary = [g for g in summary if own(g["ip"])]
    seen = store.seen_all() if seen is None else seen
    marks = store.marks_all() if marks is None else marks
    groups, host_ips, dev_first = {}, {}, {}
    for g in summary:
        groups[(g["ip"], g["host"])] = g
        host_ips.setdefault(g["host"], set()).add(g["ip"])
    for (ip, _host), (first, _last) in seen.items():
        dev_first[ip] = min(dev_first.get(ip, first), first)
    all_ips = {ip for ip, _h in groups}
    items = []
    for (ip, host), g in groups.items():
        name = names.get(ip)
        dev = classify.device_guess(name, domains=[host])
        kb = trackers.lookup(host)
        first_ever = seen.get((ip, host), (g["first"], g["last"]))[0]
        known_for = now - dev_first.get(ip, now)             # how long this device has been watched at all
        minutes, rate = longest_stream(g["points"])
        f = {"ip": ip, "device": name, "device_type": dev["type"], "device_icon": dev["icon"], "host": host,
             "kb": kb, "bare_ip": trackers.is_ip(host), "mark": (marks.get(host) or {}).get("mark"),
             "note": (marks.get(host) or {}).get("note"),
             "contacts": g["contacts"], "up": g["up"], "down": g["down"], "first": first_ever, "last": g["last"],
             "rhythm": periodicity(g["times"]),
             "new_for_device": now - first_ever < 86400 and known_for >= 3 * 86400,
             "only_device": len(host_ips[host]) == 1, "devices_total": len(all_ips),
             "night_share": (g["night"] / g["contacts"]) if g["contacts"] else 0,
             "shape": classify.shape(g["up"], g["down"], g["contacts"]),
             "stream": classify.stream(rate, minutes)}
        pts, why = score(f)
        gs = classify.guess(host, up=g["up"], down=g["down"], device=name, contacts=g["contacts"],
                            period=period_text(f["rhythm"]["period"]) if f["rhythm"] and f["rhythm"]["regular"] else None)
        if f["stream"] and dev["type"] in QUIET_KINDS:      # a PC or a phone uploads steadily for many ordinary reasons
            what = ["звук с микрофона (голос)"] if f["stream"][0] == "audio" else ["видео с камеры или экрана"]
            gs = dict(gs, title="Поток " + ("звука" if f["stream"][0] == "audio" else "видео"), data=what + gs["data"])
        items.append({"ip": ip, "device": name, "device_type": dev["type"], "device_icon": dev["icon"], "host": host,
                      "company": kb["company"] if kb else None, "kind": kb["kind"] if kb else gs["category"],
                      "title": gs["title"], "data": gs["data"], "confidence": gs["confidence"],
                      "score": pts, "level": level(pts), "why": why, "mark": f["mark"], "note": f["note"],
                      "period": period_text(f["rhythm"]["period"]) if f["rhythm"] and f["rhythm"]["regular"] else None,
                      "jitter": f["rhythm"]["jitter"] if f["rhythm"] else None,
                      "contacts": g["contacts"], "up": g["up"], "down": g["down"],
                      "first": first_ever, "last": g["last"], "new": f["new_for_device"],
                      "stream": f["stream"][0] if f["stream"] else None})
    items.sort(key=lambda i: (-i["score"], -i["up"], i["host"]))
    return {"items": items, "devices": len(all_ips), "hosts": len(host_ips), "since": since,
            "minutes": span["looks"] or 0, "first_look": span["first"], "last_look": span["last"],
            "counts": {k: sum(1 for i in items if i["level"] == k) for k in ("high", "medium", "low")}}

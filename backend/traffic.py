"""Who went where, how much and by which route — per device of the home network.

Three read-only sources on the router, joined by the device's address:
  * urllogger journal (`urls`): every site a device opened and how many times — complete, but lives
    in the router's RAM, so it starts over after a reboot;
  * nlbwmon (`nlbw`): bytes down / up per device for the current month;
  * live connections of sing-box (`live`, Clash API /connections): for each open connection — the
    device, the site, the routing section, the node it leaves through and byte counters.
    Bjorn looks once a minute and adds up the growth, so bytes and routes per site are «at least»:
    a connection that opened and closed between two looks is not seen here (the visit still is).

Node addresses never get here: names pass through router.short().
"""

import json
import threading
import time

from . import router, store

_seen = {}                 # connection id -> (up, down) at the previous look
_lock = threading.Lock()
_state = {"last": None, "error": None}
DIRECT = "напрямую"


def parse_live(text):
    """Clash /connections → [{id, ip, host, route, node, up, down}]."""
    try:
        data = json.loads(text)
    except ValueError:
        return []
    out = []
    for c in data.get("connections") or []:
        m = c.get("metadata") or {}
        chains = [x for x in (c.get("chains") or []) if x]
        ip = m.get("sourceIP") or ""
        host = (m.get("host") or m.get("destinationIP") or "").lower()
        if not ip or not host or not c.get("id"):
            continue
        section = chains[-1].replace("__section", "") if chains else ""
        if not chains or section.lower() in ("direct", "direct-out"):
            route, node = DIRECT, ""
        else:
            route = section
            node = router.short(chains[0]) if len(chains) > 1 and "__section" not in chains[0] else ""
        out.append({"id": c["id"], "ip": ip, "host": host, "route": route, "node": node,
                    "up": int(c.get("upload") or 0), "down": int(c.get("download") or 0)})
    return out


def fold(conns, now=None):
    """Add the growth since the previous look to the day's totals. → number of connections counted."""
    now = now or time.time()
    day = time.strftime("%Y-%m-%d", time.localtime(now))
    rows, fresh = {}, {}
    with _lock:
        first_look = not _state.get("looked")     # after a start every open connection looks «new» with all its bytes
        _state["looked"] = True
        for c in conns:
            pu, pd = _seen.get(c["id"], (0, 0))
            new = c["id"] not in _seen
            du, dd = max(0, c["up"] - pu), max(0, c["down"] - pd)
            fresh[c["id"]] = (c["up"], c["down"])
            if not (du or dd or new):
                continue
            k = (c["ip"], c["host"], c["route"], c["node"])
            r = rows.setdefault(k, [0, 0, 0])
            r[0] += du
            r[1] += dd
            r[2] += 1 if new else 0
        _seen.clear()
        _seen.update(fresh)
    store.flows_add(day, [(k, v) for k, v in rows.items()], now)
    per = {}                                   # the same minute per device and server, routes merged — for analysis.py
    for (ip, host, _route, _node), (du, dd, n) in rows.items():
        p = per.setdefault((ip, host), [0, 0, 0])
        p[0] += n
        if not first_look:                 # bytes of the first look were moved before Bjorn started — not this minute's
            p[1] += du
            p[2] += dd
    store.contacts_add(now, {k: tuple(v) for k, v in per.items()})
    return len(conns)


def parse_tsv(text):
    """zb-traffic devsites/devdirect: «ip site sent received» → {(ip, site): (up, down)}."""
    out = {}
    for line in (text or "").splitlines():
        p = line.split("\t")
        if len(p) >= 4 and p[2].isdigit() and p[3].isdigit():
            k = (p[0], p[1].lower())
            u, d = out.get(k, (0, 0))
            out[k] = (u + int(p[2]), d + int(p[3]))
    return out


def grow(old, new):
    """Growth between two readings of running totals. A total that went down was reset
    (router reboot, new month) — then everything it shows now is new."""
    out = {}
    for k, (u, d) in new.items():
        pu, pd = old.get(k, (0, 0))[:2]
        du = u - pu if u >= pu else u
        dd = d - pd if d >= pd else d
        if k not in old and old:
            du, dd = u, d
        if du or dd:
            out[k] = (du, dd)
    return out


def sane(growth, wan, slack=64 << 20):
    """nlbwmon breaks now and then and shows impossible numbers.
    Its growth over all devices may not exceed what came through the internet port in the same time."""
    if wan is None:
        return True
    down = sum(d for _u, d in growth.values())
    up = sum(u for u, _d in growth.values())
    return down <= wan[1] * 1.2 + slack and up <= wan[0] * 1.2 + slack


def poll_counters(now=None):
    """Read the router's running totals and add their growth to today: through the proxy per device and
    site (zb-traffic), past the proxy where sing-box knows the site (direct-out), all traffic per device
    (nlbwmon). The first reading is only a baseline — growth is counted from it."""
    now = now or time.time()
    day = time.strftime("%Y-%m-%d", time.localtime(now))
    done = {}
    wan = None
    w = router.run("wan", timeout=20)
    if w["ok"] and len(w["out"].split()) >= 2 and all(x.isdigit() for x in w["out"].split()[:2]):
        rx, tx = (int(x) for x in w["out"].split()[:2])
        prev = store.counters_get("wan").get(("", ""))
        if prev:
            wan = grow({("", ""): prev[:2]}, {("", ""): (tx, rx)}).get(("", ""), (0, 0))
        store.counters_put("wan", {("", ""): (tx, rx)}, now)
    for kind, cmd in (("proxy", "devsites"), ("direct", "devdirect"), ("total", "nlbw")):
        r = router.run(cmd, timeout=30)
        if not r["ok"]:
            done[kind] = r["error"]
            continue
        if kind == "total":
            new = {(ip, ""): (up, down) for ip, (down, up) in parse_nlbw(r["out"]).items()}
        else:
            new = parse_tsv(r["out"])
        if not new:
            done[kind] = "пусто"
            continue
        old = store.counters_get(kind)
        if old:
            g = grow(old, new)
            if kind == "total" and not sane(g, wan):
                _state["nlbw_bad"] = now           # devices «moved» more than came through the internet port
                g = {}
            store.usage_add(day, kind, g)
        store.counters_put(kind, new, now)
        done[kind] = None
    _state["counters"] = now
    return done


def poll():
    res = router.run("live", timeout=20)
    _state["last"] = time.time()
    _state["error"] = None if res["ok"] else res["error"]
    if res["ok"]:
        fold(parse_live(res["out"]))
    return res["ok"]


def _iso(stamp):
    """urllogger writes «01.02.2026 14:23:00» — turn it into a sortable «2026-02-01 14:23:00»."""
    d, _, t = (stamp or "").partition(" ")
    p = d.split(".")
    return f"{p[2]}-{p[1]}-{p[0]} {t}" if len(p) == 3 and len(p[2]) == 4 else (stamp or "")


def parse_nlbw(text):
    """`nlbw -c csv -g ip` → {ip: (down, up)} — rx is what the device received."""
    out = {}
    for line in text.splitlines()[1:]:
        p = [x.strip('"') for x in line.split("\t")]
        if len(p) >= 6 and p[2].isdigit() and p[4].isdigit():
            out[p[0]] = (int(p[2]), int(p[4]))
    return out


def report(days=1, names=None, own_net=None):
    """Per-device picture for the UI. names: {ip: name} from Bjorn's own device list.
    own_net: predicate(ip) → True for addresses of the home network (others are dropped)."""
    names = names or {}
    now = time.time()
    alltime = days == 0          # «всё время»: the router's own running totals, as they are now
    span = 3650 if alltime else days
    since_day = time.strftime("%Y-%m-%d", time.localtime(now - (span - 1) * 86400))
    cut = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now - span * 86400))
    devs, notes = {}, []

    def dev(ip):
        return devs.setdefault(ip, {"ip": ip, "name": names.get(ip), "month_down": None, "month_up": None,
                                    "up": 0, "down": 0, "visits": 0, "sites": {}})

    def site(d, host):
        return d["sites"].setdefault(host, {"host": host, "visits": 0, "last": None, "up": 0, "down": 0, "routes": {}})

    u = router.run("urls", max_age=300)
    if u["ok"]:
        for r in router.parse_urls(u["out"]):
            last = _iso(r["last"])
            if last < cut or not r["ip"] or not r["host"]:
                continue
            d = dev(r["ip"])
            if not d["name"] and r["device"]:
                d["name"] = r["device"]
            s = site(d, r["host"])
            s["visits"] += r["n"]
            d["visits"] += r["n"]
            if r["path"] and r["path"] != "/":
                s.setdefault("paths", set()).add(r["path"][:120])
            s["last"] = max(s["last"] or "", last)
    else:
        notes.append("журнал сайтов роутера (urllogger) не прочитан: " + (u["error"] or ""))
    for f in store.flows_since(since_day):          # routes only: which section / node a site went through
        d = dev(f["ip"])
        s = site(d, f["host"])
        label = f["route"] + (f" → {f['node']}" if f["node"] else "")
        r = s["routes"].setdefault(label, [0, 0])
        r[0] += f["up"]
        r[1] += f["down"]
    def counted(kind):
        if not alltime:
            return store.usage_since(since_day, kind)
        return [{"ip": ip, "host": h, "up": u, "down": d} for (ip, h), (u, d, _ts) in store.counters_get(kind).items()]

    for kind in ("proxy", "direct"):
        for f in counted(kind):
            d = dev(f["ip"])
            s = site(d, f["host"])
            s[kind + "_up"] = s.get(kind + "_up", 0) + f["up"]
            s[kind + "_down"] = s.get(kind + "_down", 0) + f["down"]
            d[kind + "_up"] = d.get(kind + "_up", 0) + f["up"]
            d[kind + "_down"] = d.get(kind + "_down", 0) + f["down"]
    # «всё время»: nlbwmon counts from the start of the month, the proxy from zb-traffic's start —
    # different spans, so «напрямую» is not derived from them
    totals = {} if alltime else {f["ip"]: f for f in store.usage_since(since_day, "total")}
    for ip, f in totals.items():
        d = dev(ip)
        d["total_up"], d["total_down"] = f["up"], f["down"]
    n = router.run("nlbw", max_age=300)
    if n["ok"]:
        for ip, (down, up) in parse_nlbw(n["out"]).items():
            if ip in devs or (own_net and own_net(ip)):
                d = dev(ip)
                d["month_down"], d["month_up"] = down, up
    else:
        notes.append("счётчик трафика роутера (nlbwmon) не прочитан: " + (n["error"] or ""))
    out, top = [], {}
    for d in devs.values():
        if own_net and not own_net(d["ip"]):
            continue
        for x in d["sites"].values():           # the whole network: what the router's Telegram report used to list
            t = top.setdefault(x["host"], {"host": x["host"], "visits": 0, "bytes": 0, "devices": 0})
            t["visits"] += x["visits"]
            t["bytes"] += x.get("proxy_up", 0) + x.get("proxy_down", 0) + x.get("direct_up", 0) + x.get("direct_down", 0)
            t["devices"] += 1
        for s in d["sites"].values():
            s["up"] = s.get("proxy_up", 0) + s.get("direct_up", 0)
            s["down"] = s.get("proxy_down", 0) + s.get("direct_down", 0)
            s["paths"] = sorted(s.get("paths", set()))[:5]
        d["proxy_up"], d["proxy_down"] = d.get("proxy_up", 0), d.get("proxy_down", 0)
        d["up"], d["down"] = d["proxy_up"] + d.get("direct_up", 0), d["proxy_down"] + d.get("direct_down", 0)
        if "total_down" in d:
            # «напрямую» = everything the device moved (nlbwmon) minus what went through the proxy
            d["direct_down"] = max(0, d["total_down"] - d["proxy_down"])
            d["direct_up"] = max(0, d["total_up"] - d["proxy_up"])
            d["direct_known"] = True
        else:
            d["direct_known"] = "direct_down" in d
            d.setdefault("direct_down", 0)
            d.setdefault("direct_up", 0)
        sites = sorted(d["sites"].values(), key=lambda s: (-(s["up"] + s["down"]), -s["visits"]))
        routes = {}
        for s in sites:
            s["routes"] = [{"route": k, "up": v[0], "down": v[1]}
                           for k, v in sorted(s["routes"].items(), key=lambda kv: -(kv[1][0] + kv[1][1]))]
            for r in s["routes"]:
                t = routes.setdefault(r["route"], [0, 0])
                t[0] += r["up"]
                t[1] += r["down"]
        d["site_count"] = len(sites)
        d["sites"] = sites[:60]
        d["routes"] = [{"route": k, "up": v[0], "down": v[1]}
                       for k, v in sorted(routes.items(), key=lambda kv: -(kv[1][0] + kv[1][1]))][:12]
        out.append(d)
    out.sort(key=lambda d: (-(d["proxy_down"] + d["proxy_up"] + d["direct_down"] + d["direct_up"]), -d["visits"]))
    net = {k: sum(d[k] for d in out) for k in ("proxy_down", "proxy_up", "direct_down", "direct_up")}
    return {"devices": out, "notes": notes, "days": days, "polled": _state["last"], "poll_error": _state["error"],
            "net": net, "counting_since": store.usage_first_day(),
            "top": sorted(top.values(), key=lambda t: (-t["bytes"], -t["visits"]))[:30],
            "nlbw_bad": bool(_state.get("nlbw_bad") and now - _state["nlbw_bad"] < max(days, 1) * 86400),
            "mode": "all" if alltime else "days"}

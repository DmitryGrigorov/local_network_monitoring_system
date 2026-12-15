"""Network Monitoring System FastAPI backend.

A passive Wi-Fi site-survey + LAN inventory tool with a Viking mascot.
Scan your OWN networks and property only.
"""

import asyncio
import csv
import io
import json
import os
import subprocess
import threading
import time

from fastapi import FastAPI, Body, Request
from fastapi.responses import JSONResponse, FileResponse, Response
from fastapi.staticfiles import StaticFiles

from . import classify, history, store, wifi, lan, game, ports, channels
from . import guard, i18n, journal, notify, router, secretbox, settings, traffic, watch
from . import analysis, lanwatch, procnet

WEB_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "web")
SCAN_INTERVAL = 6    # seconds between automatic Wi-Fi scans
LAN_INTERVAL = 600   # seconds between background checks of the own network (new devices)

app = FastAPI(title="Network Monitoring System", version="1.0")
_ALLOWED_HOSTS = ("127.0.0.1", "localhost", "[::1]")


@app.middleware("http")
async def _local_only(request: Request, call_next):
    """The API holds the owner's settings and Wi-Fi passwords, so it answers this PC's own page only:
    a foreign Host (DNS rebinding) or a request sent by another site's page (Origin) is refused."""
    host = (request.headers.get("host") or "").rsplit(":", 1)[0]
    origin = request.headers.get("origin")
    if request.url.path.startswith("/api/"):
        ok_origin = origin is None or origin.split("://", 1)[-1].rsplit(":", 1)[0] in _ALLOWED_HOSTS
        if host not in _ALLOWED_HOSTS or not ok_origin:
            return JSONResponse(status_code=403, content={"error": "только с этого компьютера"})
    response = await call_next(request)
    if request.url.path == "/" or request.url.path.startswith("/web/"):
        # the page and its files change with every update: the browser must re-check them (cheap 304)
        response.headers["Cache-Control"] = "no-cache"
    return response


# current survey location label, set from the UI as you move around
_current_location = {"label": ""}
_last_note = {"wifi": None}
_known_ssids = set()

# what each scanner is doing, for the UI: spinner while running, «обновлено N с назад», result summary
_scans = {k: {"running": False, "started": None, "finished": None, "done_started": None,
              "found": 0, "new": 0, "note": None}
          for k in ("wifi", "lan", "ports")}
_lan_lock = threading.Lock()    # background and manual device scans must not run at once
_LIVE_WINDOW = 3 * SCAN_INTERVAL + 4   # an AP not heard for this long is «не в эфире»


def _begin(kind):
    _scans[kind].update(running=True, started=time.time())


def _end(kind, found, new, note=None):
    st = _scans[kind]
    st.update(running=False, finished=time.time(), done_started=st["started"], found=found, new=new, note=note)


def _net_id():
    net = lan.current_network()
    return net["id"] if net else None


def _do_wifi_scan():
    _begin("wifi")
    try:
        aps, note = wifi.scan()
    except Exception:
        _end("wifi", 0, 0, "ошибка скана")
        raise
    _last_note["wifi"] = note
    game.award("scan")
    new = 0
    for ap in aps:
        is_new_ap = store.upsert_network(ap, _current_location["label"])
        history.record_network(ap)
        ssid = ap.get("ssid") or ""
        if is_new_ap:
            new += 1
            label = ssid or ap["bssid"]
            game.award("new_ap", f"Новая точка: {label}")
        if ssid and ssid not in _known_ssids:
            _known_ssids.add(ssid)
            game.award("new_ssid", f"Новая сеть: {ssid}")
        if (ap.get("band") or "").startswith("5"):
            g = game.load()
            if not g.get("seen_5ghz"):
                game.award("band_5", f"5 ГГц: {ssid or ap['bssid']}")
    if any(not ap.get("ssid") for ap in aps):
        game.mark("hidden_seen")
    game.observe(live=len(aps))
    _end("wifi", len(aps), new, note)
    return len(aps), note, new


def _do_lan_scan():
    """One device scan at a time; a caller that finds one running waits for it and reuses its result."""
    if not _lan_lock.acquire(blocking=False):
        with _lan_lock:
            pass
        st = _scans["lan"]
        return st["found"], st["note"], st["new"]
    try:
        _begin("lan")
        try:
            return _lan_scan_locked()
        except Exception:
            _end("lan", 0, 0, "ошибка скана")
            raise
    finally:
        _lan_lock.release()


def _lan_scan_locked():
    net = lan.current_network(max_age=0)     # the network may have changed since the last look
    net_id = net["id"] if net else None
    hosts, note = lan.scan()
    game.observe(net_id=net_id)
    # первая перепись именно этой сети — знакомство, а не тревога
    first_run = net_id is None or store.count_hosts(net_id) == 0
    # devices the owner asked to watch: report when they come and go
    watched = {h["mac"]: h for h in (store.all_hosts(net_id) if net_id else []) if h.get("rule") == "watch"}
    last_lan = _scans["lan"]["done_started"]
    was_online = {m for m, h in watched.items() if last_lan and (h.get("last_seen") or 0) >= last_lan}
    seen_now = set()
    new = 0
    for h in hosts:
        key = h.get("mac") or h.get("ip")
        if not key:
            continue
        is_new, _trusted = store.upsert_host(key, h.get("ip"), h.get("hostname"), h.get("random_mac"), net_id)
        seen_now.add(key)
        if h.get("mac"):
            store.drop_ip_keyed(h["ip"], h["mac"])
        if is_new:
            new += 1
            name = h.get("hostname") or h.get("ip")
            game.award("new_host", f"Устройство в сети: {name}")
            # первая перепись сети — это знакомство, а не тревога; дальше любой новичок — повод проверить
            if not first_run:
                notify.alert("new_device", device_alert(h, net))
    names = {h["mac"]: h.get("name") for h in (store.all_hosts(net_id) if net_id else [])}
    history.record_devices(net_id, hosts, names, quiet=first_run)
    if last_lan:
        for mac, h in watched.items():
            who = h.get("name") or h.get("hostname") or h.get("ip") or mac
            if mac in seen_now and mac not in was_online:
                store.add_event("system", f"👁 {who} появилось в сети")
                notify.send(f"🛡 Network Monitoring System\n👁 {who} появилось в сети")
            elif mac not in seen_now and mac in was_online:
                store.add_event("system", f"👁 {who} пропало из сети")
                notify.send(f"🛡 Network Monitoring System\n👁 {who} пропало из сети")
    _end("lan", len(hosts), new, note)
    return len(hosts), note, new


def device_alert(h, net=None):
    """A new device as a short list — what we know and, plainly, what we don't."""
    rname = router.known_names().get(h.get("ip") or "")
    rows = [f"• имя: {h.get('hostname') or rname or 'не называет себя'}"
            + (f" (так его зовёт роутер)" if rname and not h.get("hostname") else ""),
            f"• адрес: {h.get('ip') or '?'}",
            f"• MAC: {h.get('mac') or 'не удалось узнать (устройство не ответило на ARP)'}"]
    if h.get("random_mac"):
        rows.append("• MAC случайный — так прячутся телефоны и планшеты («частный адрес Wi‑Fi»)")
    g = classify.device_guess(h.get("hostname") or rname, h.get("random_mac"), (),
                              router.domains_by_ip().get(h.get("ip") or "", ()))
    rows.append(f"• похоже на: {g['icon']} {g['label']} (предположение, уверенность {g['confidence']})"
                + (f" — {'; '.join(g['why'])}" if g["type"] != "unknown" else ""))
    if net:
        rows.append(f"• сеть: {net.get('cidr')}")
    rows.append("Если это не твоё — проверь роутер; если твоё — отметь ✓ «своё» во вкладке «Сеть».")
    return "📱 Новое устройство в сети\n" + "\n".join(rows)


def _do_port_check(ips=None):
    """Open ports of own devices; logs newly opened risky ports and rewards closed ones."""
    # only devices of the current network: another network may reuse the same addresses
    hosts = {h["ip"]: h for h in store.all_hosts(_net_id()) if h.get("ip")}
    targets = [i for i in (ips or hosts) if lan.in_own_network(i)]
    _begin("ports")
    try:
        results = ports.check_many(targets)
    except Exception:
        _end("ports", 0, 0, "ошибка проверки")
        raise
    risky_now = 0
    for ip, found in results.items():
        h = hosts.get(ip)
        if not h:
            continue
        name = h.get("name") or h.get("hostname") or ip
        before = {p["port"] for p in (h.get("ports") or []) if p["level"] == "high"}
        after = {p["port"] for p in found if p["level"] == "high"}
        risky_now += len(after)
        for p in found:
            if p["level"] == "high" and p["port"] not in before:
                notify.alert("risky_port", f"⚠ {name}: открыт {p['service']} ({p['port']}) — {p['note']}", mac=h["mac"])
        if h.get("ports") is not None:
            for port in before - after:
                game.award("harden", f"{name}: порт {port} закрыт")
        history.record_ports(h, h.get("ports"), found)
        store.set_host_ports(h["mac"], found)
    game.award("audit", f"Проверка портов: устройств {len(results)}, опасных портов {risky_now}")
    if len(results) >= 3 and risky_now == 0:
        game.mark("clean_audit")
    _end("ports", len(results), risky_now)
    return len(results), risky_now


async def _lan_loop():
    """Watch the own network in the background: new devices show up without pressing anything,
    and switching to another network triggers a fresh device scan of that network."""
    await asyncio.sleep(3)
    last_net, last_scan = None, 0.0
    while True:
        try:
            net_id = await asyncio.to_thread(_net_id)
            if net_id and (net_id != last_net or time.time() - last_scan >= LAN_INTERVAL):
                if last_net and net_id != last_net:
                    store.add_event("system", "🔀 Другая сеть — пересчитываю устройства")
                last_net, last_scan = net_id, time.time()
                await asyncio.to_thread(_do_lan_scan)
        except Exception as e:
            store.add_event("error", f"lan scan: {e}")
        await asyncio.sleep(15)


async def _scanner_loop():
    # warm up SSID cache from DB so restarts don't re-award everything
    for n in store.networks_with_history(points=1):
        if n.get("ssid"):
            _known_ssids.add(n["ssid"])
    while True:
        try:
            await asyncio.to_thread(_do_wifi_scan)
        except Exception as e:  # never let the loop die
            store.add_event("error", f"wifi scan: {e}")
        await asyncio.sleep(SCAN_INTERVAL)


def _own_wifi(net_id):
    """(own Wi-Fi names, stored password) the owner entered for the router this PC is behind."""
    meta = (store.get_netmeta(net_id) if net_id else None) or {}
    names = [x.strip() for x in (meta.get("ssid") or "").split(",") if x.strip()]
    # the network this PC is connected to is the owner's by definition — watched even if nothing was typed in
    cur = _current_ssid()
    if cur and cur not in names:
        names.append(cur)
    return names, secretbox.reveal(meta.get("secret") or "") or None


_ssid_cache = {"ts": 0.0, "value": None}


def _current_ssid():
    if time.time() - _ssid_cache["ts"] > 60:
        _ssid_cache.update(ts=time.time(), value=wifi.current_ssid())
    return _ssid_cache["value"]


def _watch_round():
    net_id = _net_id()
    names, pw = _own_wifi(net_id)
    return watch.run_once(net_id=net_id, own_ssids=names, wifi_password=pw)


async def _watch_loop():
    """The night watch: a full round of checks every `interval` seconds, for as long as Bjorn runs."""
    await asyncio.sleep(8)
    while True:
        cfg = settings.load()["watch"]
        try:
            watch.keep_awake(bool(cfg.get("enabled") and cfg.get("awake")))
            if cfg.get("enabled"):
                await asyncio.to_thread(_watch_round)
        except Exception as e:
            store.add_event("error", f"дозор: {e}")
        # sleep in short steps so a changed interval or the «проверить сейчас» button is picked up soon
        deadline = time.time() + max(60, int(cfg.get("interval") or 300))
        while time.time() < deadline and not _watch_kick.is_set():
            await asyncio.sleep(2)
        _watch_kick.clear()


_watch_kick = threading.Event()


async def _flows_loop():
    """Once a minute: which device is talking to what and by which route (router's live connections);
    every 5 minutes: the router's running byte totals (through the proxy / past it / all) per device."""
    await asyncio.sleep(20)
    n = 0
    while True:
        try:
            if settings.load()["router"].get("enabled"):
                await asyncio.to_thread(traffic.poll)
                if n % 5 == 0:
                    await asyncio.to_thread(traffic.poll_counters)
        except Exception as e:
            store.add_event("error", f"трафик: {type(e).__name__}: {e}")
        n += 1
        await asyncio.sleep(60)


async def _finds_loop():
    """Once a minute: what was found goes to Telegram as one message."""
    while True:
        await asyncio.sleep(60)
        try:
            await asyncio.to_thread(history.flush)
        except Exception as e:
            store.add_event("error", f"находки в Telegram: {e}")


@app.on_event("startup")
async def _startup():
    store.init()
    store.add_event("system", "📡 Bjorn проснулся")
    app.state.finds = asyncio.create_task(_finds_loop())
    app.state.flows = asyncio.create_task(_flows_loop())
    app.state.scanner = asyncio.create_task(_scanner_loop())
    app.state.lan = asyncio.create_task(_lan_loop())
    app.state.watch = asyncio.create_task(_watch_loop())
    lanwatch.start()                 # listen-only: who searches for devices inside the home network


# ----------------------------- API ------------------------------------------

def _locations_count():
    return len(store.survey_matrix()["locations"])


@app.get("/api/state")
def api_state():
    snap = game.snapshot(_locations_count())
    net_id = _net_id()
    return {
        "bjorn": snap,
        "stats": {
            "networks": store.count_networks(),
            "live_networks": sum(1 for n in store.networks_with_history(points=1) if _is_live(n)),
            "hosts": store.count_hosts(net_id) if net_id else 0,
            "other_hosts": store.count_hosts(net_id, other=True) if net_id else store.count_hosts(),
            "locations": _locations_count(),
        },
        "net": lan.current_network(),
        "scans": _scans,
        "fx": game.take_fx(),
        "location": _current_location["label"],
        "note": _last_note["wifi"],
        "note_kind": "location" if wifi.is_location_note(_last_note["wifi"]) else None,
        "security": _security(net_id),
        "watch": _watch_brief(),
        "time": time.time(),
    }


def _security(net_id):
    """Short defensive summary for the header: what needs the owner's attention on THIS network."""
    hosts = store.all_hosts(net_id) if net_id else []
    risky = [(h, p) for h in hosts for p in (h.get("ports") or []) if p["level"] == "high"]
    unknown = [h for h in hosts if not h["trusted"]]
    weak = [n for n in store.networks_with_history(points=1)
            if (n.get("auth") or "").lower() in ("open", "открыть", "открытая", "wep")]
    return {"risky_ports": len(risky), "unknown_hosts": len(unknown),
            "checked": sum(1 for h in hosts if h.get("ports") is not None), "hosts": len(hosts),
            "weak_networks": len(weak)}


def _watch_brief():
    w = watch.snapshot()
    return {"bad": w["bad"], "warn": w["warn"], "ok": w["ok"], "enabled": w["enabled"],
            "running": w["state"]["running"], "last": w["state"]["last_end"], "interval": w["interval"]}


def _is_live(n):
    return time.time() - (n.get("last_ts") or 0) <= _LIVE_WINDOW


@app.get("/api/networks")
def api_networks():
    nets = store.networks_with_history()
    for n in nets:
        n["live"] = _is_live(n)
    # in the air now first, then strongest
    nets.sort(key=lambda n: (n["live"], n.get("signal") or 0), reverse=True)
    return {"networks": nets, "note": _last_note["wifi"]}


@app.get("/api/survey")
def api_survey():
    return store.survey_matrix()


@app.get("/api/hosts")
def api_hosts(scope: str = "current"):
    """Devices of the network this PC is on now; scope=other — those remembered from other networks."""
    net = lan.current_network()
    net_id = net["id"] if net else None
    if net_id is None:
        hosts = store.all_hosts() if scope == "other" else []
    else:
        hosts = store.all_hosts(net_id, other=(scope == "other"))
    last_lan = _scans["lan"]["done_started"]
    rnames, doms = router.known_names(), router.domains_by_ip()
    for h in hosts:                       # a reasoned guess at what the device is
        nm = h.get("name") or h.get("hostname") or rnames.get(h.get("ip") or "")
        h["router_name"] = rnames.get(h.get("ip") or "")
        h["guess"] = classify.device_guess(nm, h.get("random_mac"), h.get("ports") or (),
                                           doms.get(h.get("ip") or "", ()),
                                           router_side=classify.is_router_name(nm) and h.get("ip") != (lan.current_network() or {}).get("gateway"))
    for h in hosts:
        # answered the latest device scan of this network → online
        h["online"] = bool(scope != "other" and last_lan and (h.get("last_seen") or 0) >= last_lan)
    return {"hosts": hosts, "net": net, "scope": scope,
            "other_count": store.count_hosts(net_id, other=True) if net_id else store.count_hosts()}


@app.post("/api/hosts/forget")
def api_hosts_forget(payload: dict = Body(default={})):
    """Forget one device {mac} or everything remembered from other networks {scope: "other"}."""
    mac = ((payload or {}).get("mac") or "").strip().lower()
    if mac:
        n = store.forget_hosts(mac=mac)
    elif (payload or {}).get("scope") == "other":
        n = store.forget_hosts(keep_net_id=_net_id())
    else:
        return JSONResponse(status_code=400, content={"error": "нужен mac или scope=other"})
    if n:
        store.add_event("system", f"🧹 Забыто устройств: {n}")
    return {"ok": True, "removed": n}


@app.get("/api/events")
def api_events():
    return {"events": store.recent_events()}


@app.post("/api/location")
def api_set_location(payload: dict = Body(...)):
    label = (payload.get("label") or "").strip()
    prev = _current_location["label"]
    _current_location["label"] = label
    if label and label != prev:
        existing = store.survey_matrix()["locations"]
        if label not in existing:
            game.award("new_location", f"Новая точка съёмки: {label}")
        store.add_event("location", f"\U0001F4CD Точка: {label}")
    return {"ok": True, "location": label}


@app.post("/api/scan")
async def api_scan(payload: dict = Body(default={})):
    """kind: wifi | lan | all. Returns what was found and how much of it is new."""
    kind = (payload or {}).get("kind", "wifi")
    out = {"ok": True}
    jobs = []
    if kind in ("wifi", "all"):
        jobs.append(("wifi", asyncio.to_thread(_do_wifi_scan)))
    if kind in ("lan", "all"):
        jobs.append(("lan", asyncio.to_thread(_do_lan_scan)))
    if not jobs:
        return JSONResponse(status_code=400, content={"error": f"неизвестный вид скана: {kind}"})
    results = await asyncio.gather(*(j for _, j in jobs), return_exceptions=True)
    for (name, _), r in zip(jobs, results):
        if isinstance(r, Exception):
            out[name] = {"error": str(r)}
            store.add_event("error", f"{name} scan: {r}")
        else:
            found, note, new = r
            out[name] = {"found": found, "new": new, "note": note}
    if kind != "all":                       # keep the old flat shape for single scans
        out.update(out.pop(kind))
    return out


@app.post("/api/host")
def api_host(payload: dict = Body(...)):
    """Owner's label, «своё» and alert rule for a device: {mac, name?, trusted?, rule?}."""
    mac = (payload.get("mac") or "").strip().lower()
    ok = store.set_host_meta(mac, name=payload.get("name"), trusted=payload.get("trusted"))
    if not ok:
        return JSONResponse(status_code=404, content={"error": "нет такого устройства"})
    if "rule" in payload and not store.set_host_rule(mac, payload.get("rule") or ""):
        return JSONResponse(status_code=400, content={"error": "правило: пусто, mute или watch"})
    return {"ok": True}


@app.post("/api/ports")
async def api_ports(payload: dict = Body(default={})):
    """Open-port check of own devices: {ip} for one, nothing for all known devices."""
    ip = (payload or {}).get("ip")
    if ip and not lan.in_own_network(ip):
        return JSONResponse(status_code=400, content={"error": f"{ip} — не адрес своей подсети"})
    n, risky = await asyncio.to_thread(_do_port_check, [ip] if ip else None)
    return {"ok": True, "checked": n, "risky": risky}


@app.get("/api/channels")
def api_channels():
    return channels.analyze(store.networks_with_history(points=1))


def _csv(rows, header, name):
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";")   # «;» — Excel в русской локали открывает сразу по столбцам
    to = i18n.lang()                     # the header and the app's own words in the interface language
    w.writerow([i18n.tr(h, to) for h in header])
    w.writerows([[i18n.tr(c, to) if isinstance(c, str) else c for c in r] for r in rows])
    data = "﻿" + buf.getvalue()      # BOM — чтобы Excel понял UTF-8
    return Response(content=data, media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


@app.get("/api/export/survey.csv")
def export_survey():
    m = store.survey_matrix()
    rows = [[s] + [(m["cells"].get(f"{l}||{s}") or {}).get("best", "") for l in m["locations"]]
            for s in m["ssids"]]
    return _csv(rows, ["Сеть"] + m["locations"], "bjorn-coverage.csv")


@app.get("/api/export/hosts.csv")
def export_hosts():
    fmt = lambda ts: time.strftime("%Y-%m-%d %H:%M", time.localtime(ts)) if ts else ""
    rows = [[h.get("name") or "", h.get("hostname") or "", h.get("ip") or "", h["mac"],
             "да" if h["trusted"] else "нет", "да" if h["random_mac"] else "",
             " ".join(f"{p['port']}/{p['service']}" for p in (h.get("ports") or [])),
             fmt(h.get("first_seen")), fmt(h.get("last_seen"))] for h in store.all_hosts(_net_id())]
    return _csv(rows, ["Имя", "Имя в сети", "IP", "MAC", "Своё", "Случайный MAC", "Открытые порты",
                       "Впервые", "Последний раз"], "bjorn-devices.csv")


@app.post("/api/open-location-settings")
def api_open_location_settings():
    """Opens the OS settings page for Location services — the owner switches it on there."""
    if wifi.is_windows():
        os.startfile(wifi.LOCATION_SETTINGS_URI)
    elif wifi.is_macos():
        subprocess.run(["open", wifi.MAC_LOCATION_URI], timeout=10)
    else:
        return JSONResponse(status_code=400, content={"error": "только Windows и macOS"})
    return {"ok": True}


# ----------------------------- settings -------------------------------------

@app.get("/api/settings")
def api_settings():
    return {"settings": settings.public(), "routers": _routers(), "ssh": bool(router.shutil.which("ssh"))}


@app.post("/api/settings")
def api_settings_save(payload: dict = Body(default={})):
    out = settings.update(payload or {})
    if set(payload or {}) - {"ui"}:          # the interface language alone is no reason for a watch round
        _watch_kick.set()
    return {"ok": True, "settings": out}


@app.post("/api/tg/test")
async def api_tg_test():
    ok, err = await asyncio.to_thread(notify.send_now, "🛡 Network Monitoring System на связи: проверка уведомлений.")
    if not ok:
        return JSONResponse(status_code=400, content={"error": err})
    return {"ok": True}


@app.get("/api/router/sections")
async def api_router_sections(fresh: int = 0):
    """Bytes per routing section this month, with its nodes and sites (router's zb-traffic)."""
    return await asyncio.to_thread(router.section_traffic, 0 if fresh else 300)


@app.get("/api/router/routing")
async def api_router_routing(fresh: int = 0):
    """Routing sections as the router has them now: current path, delay, alive / total paths."""
    return await asyncio.to_thread(router.routing, 0 if fresh else 120)


@app.get("/api/bots")
def api_bots():
    """Commands of the router's Telegram bot: each report can be shown here or sent to Telegram."""
    router_cmds = [{"cmd": k, "label": v[0], "about": router.VIEWS[k][1] if k in router.VIEWS else v[0],
                    "view": k in router.VIEWS, "send": True} for k, v in router.REPORTS.items()]
    router_cmds += [{"cmd": k, "label": v[0], "about": v[1], "view": True, "send": False}
                    for k, v in router.VIEWS.items() if k not in router.REPORTS]
    return {"router": router_cmds}


@app.get("/api/router/views")
def api_router_views():
    return {"views": [{"name": k, "label": v[0], "about": v[1]} for k, v in router.VIEWS.items()]}


@app.post("/api/router/view")
async def api_router_view(payload: dict = Body(default={})):
    """One of the router's ZeroBlock monitoring commands in its «show» form — text for this screen only."""
    res = await asyncio.to_thread(router.view, str((payload or {}).get("name") or ""))
    if not res["ok"]:
        return JSONResponse(status_code=400, content={"error": res["error"]})
    return {"ok": True, "text": res["text"], "cmd": res["cmd"], "ts": res["ts"]}


@app.get("/api/router/tg-reports")
def api_router_tg_reports():
    return {"reports": [{"name": k, "label": v[0]} for k, v in router.REPORTS.items()]}


@app.post("/api/router/tg-report")
async def api_router_tg_report(payload: dict = Body(default={})):
    """Same as the router's own LuCI buttons: the router collects one of its reports and sends it to Telegram."""
    name = str((payload or {}).get("name") or "")
    res = await asyncio.to_thread(router.send_report, name)
    if not res["ok"]:
        return JSONResponse(status_code=400, content={"error": res["error"]})
    label = router.REPORTS[name][0]
    store.add_event("system", f"✈ Запрошен отчёт роутера в Telegram: {label}")
    return {"ok": True, "note": res["note"]}


def _routers():
    """Every router (home network) Bjorn has seen, the current one first: label, own Wi-Fi names,
    whether a Wi-Fi password is stored. The password itself is returned only by /reveal."""
    cur = lan.current_network()
    cur_id = cur["id"] if cur else None
    metas = {m["net_id"]: m for m in store.get_netmeta()}
    ids = ([cur_id] if cur_id else []) + [i for i in list(metas) + store.known_net_ids() if i != cur_id]
    out, seen = [], set()
    for i in ids:
        if i in seen:
            continue
        seen.add(i)
        m = metas.get(i) or {}
        out.append({"net_id": i, "current": i == cur_id, "label": m.get("label") or "",
                    "ssid": m.get("ssid") or "", "password_set": bool(m.get("secret")),
                    "connected_ssid": _current_ssid() if i == cur_id else None,
                    "gateway": cur.get("gateway") if i == cur_id else None,
                    "cidr": cur.get("cidr") if i == cur_id else None,
                    "devices": store.count_hosts(i)})
    return out


@app.post("/api/router-meta")
def api_router_meta(payload: dict = Body(...)):
    """{net_id, label?, ssid?, password?, password_clear?} — the owner's notes about one router."""
    net_id = (payload.get("net_id") or "").strip()
    if not net_id or net_id not in {r["net_id"] for r in _routers()}:
        return JSONResponse(status_code=404, content={"error": "нет такого роутера"})
    pw = payload.get("password")
    secret = None
    if payload.get("password_clear"):
        secret = ""
    elif pw:
        if len(pw) > 63:
            return JSONResponse(status_code=400, content={"error": "пароль Wi‑Fi не длиннее 63 символов"})
        secret = secretbox.protect(pw)
    store.set_netmeta(net_id, label=payload.get("label"), ssid=payload.get("ssid"), secret=secret)
    _watch_kick.set()
    return {"ok": True, "routers": _routers(), "issue": guard.password_issue(pw) if pw else None}


@app.post("/api/router-meta/reveal")
def api_router_reveal(payload: dict = Body(...)):
    """The stored Wi-Fi password of one router — on the owner's click only (POST, this PC only)."""
    meta = store.get_netmeta((payload.get("net_id") or "").strip())
    if not meta or not meta.get("secret"):
        return JSONResponse(status_code=404, content={"error": "пароль не сохранён"})
    pw = secretbox.reveal(meta["secret"])
    if not pw:
        return JSONResponse(status_code=409, content={"error": "пароль сохранён под другой учётной записью Windows — впиши заново"})
    return {"ok": True, "password": pw, "ssid": (meta.get("ssid") or "").split(",")[0].strip()}


@app.post("/api/router-meta/forget")
def api_router_forget(payload: dict = Body(...)):
    return {"ok": True, "removed": store.forget_netmeta((payload.get("net_id") or "").strip()), "routers": _routers()}


# ----------------------------- protection & night watch ----------------------

@app.get("/api/watch")
def api_watch(hours: int = 24):
    snap = watch.snapshot()
    hours = max(1, min(720, hours))
    snap["log"] = store.watch_log_since(time.time() - hours * 3600, limit=200)
    snap["incidents"] = watch.incidents(hours)
    return snap


@app.get("/api/traffic")
async def api_traffic(days: int = 1):
    """Sites, bytes and routes per device of the home network (read from the router)."""
    net_id = _net_id()
    names = {}
    for h in (store.all_hosts(net_id) if net_id else []):
        if h.get("ip"):
            names[h["ip"]] = h.get("name") or h.get("router_name") or h.get("hostname") or None
    return await asyncio.to_thread(traffic.report, 0 if days == 0 else max(1, min(30, days)), names, lan.in_own_network)


def _names():
    net_id = _net_id()
    names = dict(router.known_names(max_age=86400))
    for h in (store.all_hosts(net_id) if net_id else []):
        if h.get("ip") and (h.get("name") or h.get("router_name") or h.get("hostname")):
            names[h["ip"]] = h.get("name") or h.get("router_name") or h.get("hostname")
    return names


@app.get("/api/analysis")
async def api_analysis(days: int = 1):
    """Surveillance analysis over what this computer has collected: device → server, rhythm, size of what
    goes up, a guess at what it is, and a score with reasons. Computed locally, shown locally."""
    rep = await asyncio.to_thread(analysis.report, max(1, min(7, days)), _names(), lan.in_own_network)
    return dict(rep, items=rep["items"][:300])


@app.post("/api/analysis/mark")
async def api_analysis_mark(payload: dict = Body(default={})):
    """The owner's verdict on a server: 'ok' (своё), 'watch' (под наблюдением) or '' (снять). Kept on this computer."""
    host = str((payload or {}).get("host") or "").strip().lower()[:200]
    mark = str((payload or {}).get("mark") or "")
    if not host or mark not in ("ok", "watch", ""):
        return JSONResponse(status_code=400, content={"error": "нужен адрес и метка ok / watch"})
    store.mark_set(host, mark, str((payload or {}).get("note") or "")[:200] or None)
    analysis.forget_cache()
    return {"ok": True}


@app.get("/api/pc/programs")
async def api_pc_programs():
    """Which program on this computer is connected to which server right now (local read only)."""
    return await asyncio.to_thread(procnet.report)


@app.get("/api/lan/discovery")
async def api_lan_discovery(days: int = 7):
    """Who searches for devices inside the home network (mDNS / SSDP heard by this computer)."""
    return await asyncio.to_thread(lanwatch.report, _names(), max(1, min(30, days)), lan._local_ip())


@app.post("/api/watch/run")
async def api_watch_run():
    if watch._state["running"]:
        return {"ok": True, "already": True}
    events = await asyncio.to_thread(_watch_round)
    return {"ok": True, "events": len(events)}


@app.get("/api/journal")
def api_journal(lines: int = 200):
    """The plain-text journal Bjorn keeps on this computer: where the file is and its last lines."""
    d = store.data_dir()
    return {"folder": journal.folder(d), "file": journal.path_for(d), "lines": journal.tail(d, max(1, min(2000, lines)))}


@app.get("/api/watch/summary")
def api_watch_summary(hours: int = 12):
    return {"text": watch.summary(max(1, min(720, hours)))}


@app.post("/api/watch/summary/send")
async def api_watch_summary_send(payload: dict = Body(default={})):
    hours = max(1, min(720, int((payload or {}).get("hours") or 12)))
    ok, err = await asyncio.to_thread(notify.send_now, watch.summary(hours))
    if not ok:
        return JSONResponse(status_code=400, content={"error": err})
    return {"ok": True}


@app.get("/api/history")
def api_history(days: int = 7, kind: str = "", q: str = "", view: str = "timeline"):
    """History of finds: timeline (days=0 — all time) or catalog, with counts per kind."""
    kind = kind if kind in history.KINDS else None
    q = q.strip()[:60] or None
    rows = history.catalog(kind, q) if view == "catalog" else history.timeline(days, kind, q)
    return {"rows": rows, "counts": history.counts(), "kinds": history.KINDS, "actions": history.ACTIONS}


@app.get("/api/export/history.csv")
def export_history():
    fmt = lambda ts: time.strftime("%Y-%m-%d %H:%M", time.localtime(ts)) if ts else ""
    rows = [[history.KINDS.get(r["kind"], r["kind"]), r["title"], r["detail"], fmt(r["first_ts"]), fmt(r["last_ts"]),
             r["seen"], "сейчас есть" if r["state"] == "present" else "пропало"] for r in history.catalog(limit=100000)]
    return _csv(rows, ["Что", "Название", "Подробности", "Впервые", "Последний раз", "Раз видели", "Сейчас"],
                "bjorn-history.csv")


def _router_cached(name):
    """The router's last report if one is cached — the overview never waits for SSH."""
    hit = router._cache.get(name)
    return hit[1] if hit and hit[1].get("ok") else None


@app.get("/api/problems")
def api_problems():
    """Everything that needs the owner's eye, from every source, worst first."""
    out = []
    # key — the watch check this line belongs to: the UI takes «когда обнаружена / открыта снова» from it
    add = lambda sev, area, title, detail, link, ts=None, key=None: out.append(
        {"sev": sev, "area": area, "title": title, "detail": detail, "link": link, "ts": ts, "key": key})
    rep = _router_cached("lansec")
    bcn = _router_cached("beacons")
    ignore = watch._patterns()
    # night watch: everything not OK right now (the router's report, if cached, is shown in detail below)
    net_id = _net_id()
    hosts = store.all_hosts(net_id) if net_id else []
    risky = any(p["level"] == "high" for h in hosts for p in (h.get("ports") or []))
    for r in store.watch_all():
        # shown in detail below: the router's reports line by line, dangerous ports per device
        if (r["key"] == "rt.lansec" and rep) or (r["key"] == "rt.beacons" and bcn) or (r["key"] == "lan.ports" and risky):
            continue
        if r["status"] in ("bad", "warn"):
            add(r["status"], "Дозор", r["title"], r["detail"], "#secWatch", r.get("since"), r["key"])
    # devices of this network: dangerous ports, unknown devices
    for h in hosts:
        name = h.get("name") or h.get("hostname") or h.get("ip")
        for p in h.get("ports") or []:
            if p["level"] == "high":
                add("bad", "Сеть", f"{name}: открыт {p['service']} ({p['port']})", p.get("note") or "", "#secRouter", None, "lan.ports")
    unknown = [h.get("name") or h.get("hostname") or h.get("ip") for h in hosts if not h["trusted"]]
    if unknown and not any(r["status"] in ("bad", "warn") and "своё" in r["title"] for r in store.watch_all()):
        add("warn", "Сеть", f"Устройств без отметки «своё»: {len(unknown)}", ", ".join(unknown[:8]), "#secRouter")
    # the router's own report (cached only): what to fix, unusual connections, foreign beacons
    if rep:
        parsed = router.parse_lansec(rep["out"])
        for s in parsed["sections"]:
            lines = s["lines"]
            for i, l in enumerate(lines):
                if l["level"] != "warn" or any(p in l["text"].lower() for p in ignore):
                    continue
                text, detail = l["text"], ""
                if text.rstrip().endswith(":"):
                    tail = []
                    for x in lines[i + 1:]:
                        if x["level"] in ("warn", "ok"):
                            break
                        tail.append(x["text"])
                    text, detail = f"{s['title']}: {text.rstrip(': ')}", " · ".join(tail)
                add("warn", "Роутер", text, detail, "#secGuard", rep.get("ts"), "rt.lansec")
    if bcn:
        parsed_b = router.parse_beacons(bcn["out"])
        traces = router.trace(parsed_b["foreign"], fetch=False)
        for icon, sev, title in (("🎯", "bad", "Маячки: сейчас трекают"), ("🆕", "warn", "Маячки: новые, без метки")):
            body = router.beacon_lines(parsed_b, icons=icon, traces=traces)[1:]   # without the section heading
            if body:
                add(sev, "Роутер", f"{title} ({sum(1 for x in body if x.startswith('•'))})",
                    "\n".join(body), "#secGuard", bcn.get("ts"), "rt.beacons")
    # open / WEP networks nearby
    weak = [n for n in store.networks_with_history(points=1)
            if (n.get("auth") or "").lower() in ("open", "открыть", "открытая", "wep") and _is_live(n)]
    if weak:
        add("warn", "📶 Эфир", f"Открытых/WEP сетей рядом: {len(weak)}",
            ", ".join(n.get("ssid") or n["bssid"] for n in weak[:6]), "#secAir")
    # alerts of the last 24 hours that are not already covered above
    seen_titles = " ".join(p["title"] for p in out).lower()
    grouped = {}                                # «Новое устройство в сети: X» ×17 → one line
    for e in store.recent_events(300):
        if e["kind"] != "alert" or time.time() - e["ts"] >= 86400:
            continue
        text = e["text"].lstrip("⚠📱🔴 ").strip()
        if "\n" in text:                       # new-style list alert: heading line + «• адрес: …»
            first, _, body = text.partition("\n")
            ip = next((l.split(":", 1)[1].strip() for l in body.splitlines() if l.startswith("• адрес:")), "")
            core, rest = first.rstrip(":"), ip
        else:
            core, _, rest = text.partition(":")
        if core.lower() in seen_titles:
            continue
        g = grouped.setdefault(core, {"ts": e["ts"], "rest": []})
        g["rest"].append(rest.strip().split(" · ")[0] if rest else "")
    for core, g in grouped.items():
        n = len(g["rest"])
        title = core if n == 1 and not g["rest"][0] else (f"{core}: {g['rest'][0]}" if n == 1 else f"{core} — {n} за сутки")
        add("info", "Тревога", title, ", ".join(x for x in g["rest"] if x)[:300] if n > 1 else "", "#secLog", g["ts"])
    order = {"bad": 0, "warn": 1, "info": 2}
    out.sort(key=lambda p: (order[p["sev"]], -(p["ts"] or 0)))
    # suspicious activity: fresh finds from the router and new devices in the last 24 h
    recent = [r for r in history.timeline(1) if r["action"] in ("new", "opened", "back")
              and r["kind"] in ("device", "port", "conn", "beacon", "contact")]
    return {"problems": out, "recent": recent[:30],
            "counts": {k: sum(1 for p in out if p["sev"] == k) for k in order}}


@app.get("/api/router/report")
async def api_router_report(fresh: int = 0):
    """The router's own security report (zb-lansec show), read-only; cached for 10 minutes."""
    rep = await asyncio.to_thread(router.lansec, 0 if fresh else 600)
    if rep.get("ok"):
        b = await asyncio.to_thread(router.beacons, 0 if fresh else 600)
        if b.get("ok"):
            doms = [router.parse_beacon_item(i)["domain"] for s in b["sections"] for i in s["items"]]
            traces = await asyncio.to_thread(router.trace, doms, 0 if fresh else 600)
            warned = set()
            b["details"] = {}
            for s in b["sections"]:
                for i in s["items"]:
                    it = router.parse_beacon_item(i)
                    b["details"][it["domain"]] = router.describe_beacon(it, traces.get(it["domain"].lower()), warned)
        rep["beacons"] = b if b.get("ok") else None
    return rep


# ----------------------------- static UI ------------------------------------

@app.get("/")
def index():
    return FileResponse(os.path.join(WEB_DIR, "index.html"))


app.mount("/web", StaticFiles(directory=WEB_DIR), name="web")


@app.exception_handler(Exception)
async def _unhandled(_req, exc):  # keep API responses JSON even on error
    return JSONResponse(status_code=500, content={"error": str(exc)})

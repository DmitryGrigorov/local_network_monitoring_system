"""Night watch: Network Monitoring System keeps checking the things that have broken before and writes down every
change of state, so in the morning there is a timeline instead of a guess.

Each round collects checks {key, grp, title, status, detail}; status is ok | warn | bad | unknown.
Rules that came out of real incidents:
  * one failed probe is not an incident — a check must fail DOWN_AFTER rounds in a row before
    Bjorn logs it and writes to Telegram (flapping paths, a busy router);
  * «unknown» (could not measure) neither raises nor clears anything;
  * only transitions are reported: «сломалось» once, «восстановилось» once with the duration;
  * a gap in the rounds (the PC slept) is itself written to the log — silence is not «all quiet».
"""

import platform
import socket
import ssl
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from . import guard, journal, lan, notify, router, settings, store

DOWN_AFTER = 2
_IS_WIN = platform.system().lower().startswith("win")
_state = {"running": False, "last_start": None, "last_end": None, "round": 0, "took": 0.0,
          "last_summary_day": None, "started": time.time()}
_lock = threading.Lock()

GROUPS = {
    "internet": ("🌐", "Интернет и DNS", "internet"),
    "router": ("📡", "Роутер", "router"),
    "routing": ("🧭", "Маршрутизация", "routing"),
    "lan": ("⌂", "Устройства", None),          # тревоги по устройствам шлёт сам сканер
    "wifi": ("📶", "Wi‑Fi", "weak_wifi"),
    "pc": ("💻", "Этот ПК", "pc"),
}


def C(key, grp, title, status, detail, value=None):
    return {"key": key, "grp": grp, "title": title, "status": status, "detail": detail, "value": value}


# ---- collectors ---------------------------------------------------------------

# direct: must work with any routing; routed: services that may need the router's routing
DIRECT = (("ya.ru", 443), ("gosuslugi.ru", 443))
ROUTED = (("api.telegram.org", "Telegram"), ("www.youtube.com", "YouTube"), ("chatgpt.com", "ChatGPT"),
          ("www.gstatic.com", "Google"))


def _tcp(host, port, timeout=5):
    t = time.time()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return round((time.time() - t) * 1000)
    except OSError:
        return None


def _tls(host, timeout=7):
    """TLS handshake with certificate check → (ms, error). A reset or a bad certificate on a
    blocked site is exactly what DPI does, so the kind of failure goes into the detail."""
    t = time.time()
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=timeout) as s:
            with ctx.wrap_socket(s, server_hostname=host):
                return round((time.time() - t) * 1000), None
    except ssl.SSLCertVerificationError:
        return None, "подменён сертификат"
    except socket.timeout:
        return None, "таймаут"
    except ConnectionResetError:
        return None, "соединение сброшено"
    except socket.gaierror:
        return None, "имя не разрешилось (DNS)"
    except OSError as e:
        return None, type(e).__name__


def _dns(name, timeout=6):
    box = {}

    def work():
        t = time.time()
        try:
            socket.getaddrinfo(name, 443)
            box["ms"] = round((time.time() - t) * 1000)
        except OSError:
            box["ms"] = None
    th = threading.Thread(target=work, daemon=True)
    th.start()
    th.join(timeout)
    return box.get("ms", -1)       # -1: still hanging after the timeout


def gateway_ms(gw):
    """Time of a TCP connect to the router itself (its DNS or web port) — the local leg of every
    request. None when no port answered: some routers keep all of them closed, so it is not an alarm."""
    for port in (53, 80, 443):
        ms = _tcp(gw, port, timeout=2)
        if ms is not None:
            return ms
    return None


def internet_checks():
    out = []
    gw = (lan.current_network() or {}).get("gateway")
    if gw:
        ms = gateway_ms(gw)
        out.append(C("net.gw", "internet", "Отклик роутера", "ok" if ms is not None else "unknown",
                     f"{ms} мс" if ms is not None else "роутер не отвечает на TCP 53/80/443 — отклик не измерить", ms))
    direct = [_tcp(h, p) for h, p in DIRECT]
    if any(d is not None for d in direct):
        best = min(d for d in direct if d is not None)
        out.append(C("net.direct", "internet", "Интернет напрямую", "ok",
                     f"{best} мс до российских сайтов", best))
    else:
        out.append(C("net.direct", "internet", "Интернет напрямую", "bad", "российские сайты не отвечают — провайдер или роутер"))
    # a fresh name each round defeats caches: this is the hot path that a slow section DNS stalls
    ms = _dns(f"t{int(time.time())}.cloudflare.com")
    ms2 = _dns("ya.ru")
    worst = -1 if -1 in (ms, ms2) else max(ms or 0, ms2 or 0)
    if ms2 is None:
        out.append(C("net.dns", "internet", "DNS", "bad", "имена не разрешаются"))
    elif worst == -1 or worst > 3000:
        out.append(C("net.dns", "internet", "DNS", "warn", "ответ дольше 3 с — так тормозит каждый новый сайт", worst))
    else:
        out.append(C("net.dns", "internet", "DNS", "ok", f"новое имя — {ms if ms is not None else '—'} мс, известное — {ms2} мс", worst))
    out[-1]["dns"] = (ms, ms2)
    with ThreadPoolExecutor(max_workers=4) as ex:
        res = list(ex.map(lambda x: _tls(x[0]), ROUTED))
    bad = [(name, err) for (_h, name), (ms_, err) in zip(ROUTED, res) if ms_ is None]
    for (host, name), (ms_, err) in zip(ROUTED, res):
        out.append(C(f"net.via.{host}", "internet", f"{name} через маршрутизацию",
                     "ok" if ms_ is not None else "bad",
                     f"TLS за {ms_} мс" if ms_ is not None else f"не открывается: {err}", ms_))
    # «internet is alive» is the direct check, wherever it stands in the list: with a known gateway the first
    # entry is the router's reply, and a router that keeps TCP 53/80/443 closed must not hide a dead bypass
    alive = any(c["key"] == "net.direct" and c["status"] == "ok" for c in out)
    if len(bad) == len(ROUTED) and alive:
        out.append(C("net.bypass", "internet", "Обход блокировок", "bad",
                     "ни один сервис за рубежом не открывается при живом интернете — маршрутизация роутера не работает"))
    else:
        out.append(C("net.bypass", "internet", "Обход блокировок", "ok", f"открывается {len(ROUTED) - len(bad)} из {len(ROUTED)}"))
    return out


def _pct(v):
    try:
        return int(str(v).rstrip("%"))
    except (TypeError, ValueError):
        return None


def router_checks(round_no):
    out = []
    if not settings.load()["router"].get("enabled"):
        return out
    _u, host, err = router.target()
    if err:
        return [C("rt.reach", "router", "Роутер по SSH", "unknown", err)]
    h = router.health()
    if not h["ok"]:
        alive = lan._ping(host)
        return [C("rt.reach", "router", "Роутер по SSH", "bad" if not alive else "warn",
                  ("роутер не отвечает даже на ping — " if not alive else "ping есть, но ") + h["error"])]
    out.append(C("rt.reach", "router", "Роутер по SSH", "ok", f"отвечает, работает {_dur(int(h.get('up') or 0))}",
                 float(h.get("up") or 0)))
    prev = store.watch_get("rt.reach")
    if prev and prev.get("value") and float(h.get("up") or 0) + 120 < prev["value"]:
        store.watch_log_add("rt.reboot", "router", "Роутер перезагрузился", "warn",
                            f"до этого работал {_dur(int(prev['value']))}")
        notify.alert("router", "📡 Роутер перезагрузился (до этого работал " + _dur(int(prev["value"])) + ")")
    sb = h.get("sb") == "1"
    out.append(C("rt.singbox", "router", "sing-box (маршрутизация)", "ok" if sb else "bad",
                 "работает" if sb else "не запущен — вся сеть идёт напрямую, обход блокировок не работает"))
    nft = (h.get("nft") or "0") != "0"
    out.append(C("rt.nft", "router", "Правила ZeroBlock (nft)", "ok" if nft else "bad",
                 "таблица на месте" if nft else "таблицы zeroblock нет — трафик не заворачивается в туннели"))
    dup = int(h.get("dup") or 0)
    out.append(C("rt.dup", "router", "Дубли списков в секциях", "bad" if dup else "ok",
                 f"в журнале «Duplicate community_list» ×{dup} — ZeroBlock гасит sing-box" if dup else "нет"))
    dns = h.get("dns") == "1"
    out.append(C("rt.dns", "router", "DNS на роутере", "ok" if dns else "bad",
                 "отвечает" if dns else "dnsmasq/sing-box не разрешает имена — у всей сети «нет интернета»"))
    wan = h.get("wan") == "1"
    out.append(C("rt.wan", "router", "Провайдер (WAN)", "ok" if wan else "bad",
                 "есть связь" if wan else "роутер не видит интернет — авария у провайдера или кабель"))
    mem = int(h.get("mem") or 0)
    out.append(C("rt.mem", "router", "Память роутера", "warn" if 0 < mem < 40 else "ok", f"свободно {mem} МБ", mem))
    oom = int(h.get("oom") or 0)
    prev_oom = store.watch_get("rt.oom")
    oom_new = oom - int(prev_oom["value"] or 0) if prev_oom and prev_oom.get("value") is not None else 0
    out.append(C("rt.oom", "router", "Нехватка памяти (OOM)", "warn" if oom_new > 0 else "ok",
                 f"новых записей в журнале: {oom_new}" if oom_new > 0 else "новых записей нет", oom))
    for key, title in (("disk", "Флеш роутера"), ("tmp", "Временная память /tmp")):
        p = _pct(h.get(key))
        if p is not None:
            out.append(C(f"rt.{key}", "router", title, "warn" if p >= 85 else "ok", f"занято {p}%", p))
    try:
        load = float(h.get("load") or 0)
    except ValueError:
        load = 0.0
    out.append(C("rt.load", "router", "Нагрузка роутера", "warn" if load >= 4 else "ok", f"load {load}", load))
    cron = h.get("cron") == "1"
    out.append(C("rt.cron", "router", "Планировщик (cron)", "ok" if cron else "warn",
                 "работает" if cron else "не запущен — отчёты и сторожа роутера молчат"))
    ttyd = h.get("ttyd") == "1"
    out.append(C("rt.ttyd", "router", "Терминал в браузере (ttyd)", "warn" if ttyd else "ok",
                 "включён — root-консоль доступна всем в домашней сети" if ttyd else "выключен"))
    zberr = int(h.get("zberr") or 0)
    prev_err = store.watch_get("rt.zberr")
    grew = zberr - int(prev_err["value"] or 0) if prev_err and prev_err.get("value") is not None else 0
    out.append(C("rt.zberr", "router", "Ошибки ZeroBlock в журнале", "warn" if grew >= 5 else "ok",
                 f"+{grew} за интервал (всего {zberr})" if grew > 0 else f"новых нет (всего {zberr})", zberr))
    kb = int(h.get("cfgkb") or 0)
    if kb:
        out.append(C("rt.cfg", "router", "Размер конфига ZeroBlock", "warn" if kb >= 900 else "ok",
                     f"{kb} КБ, включено секций {h.get('sections', '?')}" + (" — от 900 КБ LuCI перестаёт открываться" if kb >= 900 else ""), kb))
    baks = int(h.get("baks") or 0)
    out.append(C("rt.baks", "router", "Бэкапы конфига на роутере", "warn" if baks > 40 else "ok", f"файлов {baks}", baks))
    for part in (h.get("awg") or "").split():
        name, _, age = part.partition(":")
        try:
            age = int(age)
        except ValueError:
            continue
        st = "ok" if 0 <= age <= 300 else "warn"
        out.append(C(f"rt.awg.{name}", "router", f"Туннель {name} (AmneziaWG)", st,
                     f"рукопожатие {_dur(age)} назад" if age >= 0 else "рукопожатия ещё не было", age))
    # the full security report is heavy: once an hour (and on the very first round)
    if round_no % max(1, 3600 // max(60, settings.load()["watch"]["interval"])) == 0:
        rep = router.lansec()
        if rep["ok"]:
            # a list: heading per warning, its devices / addresses / contacts as bullets
            lines, n = router.lansec_lines(rep, _patterns())
            out.append(C("rt.lansec", "router", "Отчёт безопасности сети (zb-lansec)", "warn" if n else "ok",
                         "\n".join(lines)[:3800] if n else "всё спокойно", n))
        else:
            out.append(C("rt.lansec", "router", "Отчёт безопасности сети (zb-lansec)", "unknown", rep["error"]))
        b = router.beacons()
        if b["ok"]:
            if b["foreign"]:
                foreign = sorted(set(b["foreign"]))
                traces = router.trace(foreign)            # from which device, where to, how much
                out.append(C("rt.beacons", "router", "Маячки на устройствах (zb-beacons)", "warn",
                             "\n".join(router.beacon_lines(b, traces=traces))[:3800], len(foreign)))
            elif b["blocked_leak"]:
                out.append(C("rt.beacons", "router", "Маячки на устройствах (zb-beacons)", "warn",
                             "заблокированный домен снова отвечает — блок не держит"))
            else:
                out.append(C("rt.beacons", "router", "Маячки на устройствах (zb-beacons)", "ok", "чужих активных нет", 0))
    return out


def routing_checks():
    out = []
    if not settings.load()["router"].get("enabled"):
        return out
    p = router.routing()
    if not p["ok"]:
        return [C("route.api", "routing", "Clash API роутера", "unknown", p["error"])]
    paths, dead = p["paths"], len(p["dead"])
    if paths:
        share = dead / paths
        out.append(C("route.paths", "routing", "Пути маршрутизации", "bad" if share >= 0.5 else ("warn" if share >= 0.25 else "ok"),
                     f"живых {paths - dead} из {paths}", dead))
    for s in p["sections"]:
        if s["total"] == 0:
            continue
        if s["alive"] == 0:
            st, d = "bad", "нет ни одного живого пути — сайты этой секции не открываются"
        elif s["delay"] == 0:
            # the auto-group switches by itself; worth a warning only when few paths are left to switch to
            st = "warn" if s["alive"] * 2 < s["total"] else "ok"
            d = f"выбранный путь {s['now']} не отвечает, живых {s['alive']} из {s['total']}"
        elif s["delay"] > 1500:
            st, d = "warn", f"{s['now']}: задержка {s['delay']} мс"
        else:
            st, d = "ok", f"{s['now']} · {s['delay']} мс · живых {s['alive']}/{s['total']}"
        out.append(C(f"route.sec.{s['name']}", "routing", f"Секция {s['name']}", st, d, s["delay"]))
    return out


def lan_checks(net_id):
    hosts = store.all_hosts(net_id) if net_id else []
    risky = [(h, p) for h in hosts for p in (h.get("ports") or []) if p["level"] == "high"]
    unknown = [h for h in hosts if not h["trusted"]]
    rnames = router.known_names()

    def who(h):
        nm = h.get("name") or h.get("hostname") or rnames.get(h.get("ip") or "")
        bits = [h.get("ip"), "случайный MAC" if h.get("random_mac") else None]
        from . import classify
        g = classify.device_guess(nm, h.get("random_mac"), h.get("ports") or (),
                                  router.domains_by_ip().get(h.get("ip") or "", ()))
        kind = f" · похоже на {g['icon']} {g['label']}" if g["type"] != "unknown" else ""
        return f"• {nm or 'без имени'} — " + " · ".join(b for b in bits if b) + kind
    out = [C("lan.unknown", "lan", "Устройства без отметки «своё»", "warn" if unknown else "ok",
             ("\n".join(who(h) for h in unknown[:15]) + (f"\n…и ещё {len(unknown) - 15}" if len(unknown) > 15 else ""))
             if unknown else "нет", len(unknown)),
           C("lan.ports", "lan", "Опасные открытые порты", "bad" if risky else "ok",
             "; ".join(f"{h.get('name') or h.get('hostname') or h.get('ip')}: {p['port']} {p['service']}" for h, p in risky[:8]) or "нет",
             len(risky))]
    return out


def _wrap(items, grp):
    return [C(i["key"], grp, i["title"], i["status"], i["detail"] + (f" → {i['fix']}" if i.get("fix") and i["status"] != "ok" else ""))
            for i in items]


def _patterns():
    return [p.strip().lower() for p in (settings.load()["watch"].get("ignore") or "").split(",") if p.strip()]


def _ignored(c, patterns):
    t = (c["title"] + " " + c["key"]).lower()
    return any(p and p in t for p in patterns)


def _dur(sec):
    sec = int(sec)
    if sec < 90:
        return f"{sec} с"
    if sec < 5400:
        return f"{round(sec / 60)} мин"
    if sec < 172800:
        return f"{sec / 3600:.1f} ч"
    return f"{round(sec / 86400)} дн"


# ---- timings for the journal file ------------------------------------------------

def _ms(v):
    return "нет ответа" if v is None else ("дольше 6 с" if v == -1 else f"{v} мс")


def timing_line(checks, round_no, took):
    """One line per round: how long each leg of the network took. Goes to the journal file only —
    the numbers are for reading a day later («когда начало тормозить»), not for alerts."""
    by = {c["key"]: c for c in checks}
    parts = [f"круг {round_no} за {took} с"]
    if "net.gw" in by:
        parts.append(f"роутер {_ms(by['net.gw'].get('value'))}")
    if "net.direct" in by:
        parts.append(f"напрямую {_ms(by['net.direct'].get('value'))}")
    if "net.dns" in by:
        new, known = by["net.dns"].get("dns") or (None, None)
        parts.append(f"DNS новое имя {_ms(new)}, известное {_ms(known)}")
    for c in checks:
        if c["key"].startswith("net.via."):
            name = c["title"].replace(" через маршрутизацию", "")
            parts.append(f"{name} {_ms(c.get('value'))}" if c["status"] == "ok" else f"{name} — {c['detail']}")
    n = {s: sum(1 for c in checks if c["status"] == s) for s in ("ok", "warn", "bad", "unknown")}
    parts.append(f"проверок: в порядке {n['ok']}, предупреждений {n['warn']}, сбоев {n['bad']}"
                 + (f", не измерено {n['unknown']}" if n["unknown"] else ""))
    return " · ".join(parts)


# ---- incidents: when found, when closed, when opened again -------------------------

def _hm(ts, now=None):
    """Clock time; with the date when it is not today."""
    lt = time.localtime(ts)
    same = time.strftime("%Y%m%d", lt) == time.strftime("%Y%m%d", time.localtime(now or time.time()))
    return time.strftime("%H:%M" if same else "%d.%m %H:%M", lt)


def episodes(rows):
    """Log entries of ONE check, oldest first → [{opened, closed, status, detail}]. A «warn» that
    turned into «bad» stays one episode; an «ok» closes it."""
    out, cur = [], None
    for r in rows:
        if r["status"] == "ok":
            if cur:
                cur["closed"] = r["ts"]
                out.append(cur)
                cur = None
        elif cur:
            cur["status"], cur["detail"] = r["status"], r["detail"]
        else:
            cur = {"opened": r["ts"], "closed": None, "status": r["status"], "detail": r["detail"]}
    if cur:
        out.append(cur)
    return out


def incidents(hours=24):
    """Every problem of the period as one record with its episodes — instead of a flat list of lines.
    → [{key, grp, title, open, status, times, episodes:[newest first], last}] — open ones first."""
    now = time.time()
    since = now - hours * 3600
    by = {}
    for r in reversed(store.watch_log_since(since, limit=2000)):
        by.setdefault(r["key"], []).append(r)
    state = {w["key"]: w for w in store.watch_all()}
    out = []
    for key, rows in by.items():
        if key == "watch.gap":
            for r in rows:
                out.append({"key": key, "grp": r["grp"], "title": r["title"], "open": False, "status": "warn",
                            "times": 1, "last": r["ts"],
                            "episodes": [{"opened": r["ts"], "closed": r["ts"], "status": "warn", "detail": r["detail"], "note": True}]})
            continue
        eps = episodes(rows)
        w = state.get(key)
        still = bool(w and w["alerted"] and w["status"] in ("bad", "warn"))
        if rows[0]["status"] == "ok":
            # it closed inside the period but opened before it: the opening is in the «восстановилось через» text
            eps.insert(0, {"opened": None, "closed": rows[0]["ts"], "status": "warn", "detail": rows[0]["detail"]})
        if eps and eps[-1]["closed"] is None:
            if still:
                eps[-1]["opened"] = min(eps[-1]["opened"], w["since"])
                eps[-1]["detail"], eps[-1]["status"] = w["detail"], w["status"]
            else:
                eps[-1]["closed"] = eps[-1]["opened"]          # the check no longer exists (removed section)
        if not eps:
            continue
        out.append({"key": key, "grp": rows[-1]["grp"], "title": rows[-1]["title"], "open": still,
                    "status": eps[-1]["status"], "times": sum(1 for e in eps if e["opened"]),
                    "last": max(e["closed"] or e["opened"] or 0 for e in eps), "episodes": eps[::-1]})
    # problems that opened before the period and are still open have no line in it — they belong here too
    for key, w in state.items():
        if key not in by and w["alerted"] and w["status"] in ("bad", "warn"):
            out.append({"key": key, "grp": w["grp"], "title": w["title"], "open": True, "status": w["status"],
                        "times": 1, "last": w["since"],
                        "episodes": [{"opened": w["since"], "closed": None, "status": w["status"], "detail": w["detail"]}]})
    out.sort(key=lambda i: (not i["open"], -i["last"]))
    return out


def _when_opened(c, since, now):
    """«обнаружено …» or «открыта снова … — N-й раз за сутки, прошлый раз закрыта в …»."""
    past = episodes(store.watch_log_key(c["key"], now - 86400))
    closed = [e for e in past if e["closed"]]
    if closed:
        return (f"🔁 открыта снова {_hm(since, now)} — {len(closed) + 1}-й раз за сутки, "
                f"прошлый раз закрыта в {_hm(closed[-1]['closed'], now)}")
    return f"🕒 обнаружено {_hm(since, now)}"


# ---- state machine --------------------------------------------------------------

def apply(checks, now=None):
    """Fold fresh results into the stored state. Returns the list of transitions it reported."""
    now = now or time.time()
    events = []
    rules = settings.load()["rules"]
    for c in checks:
        prev = store.watch_get(c["key"])
        st = c["status"]
        if st == "unknown":
            if prev is None:
                store.watch_put(c["key"], c["grp"], c["title"], "unknown", c["detail"], now, 0, False, c.get("value"))
            continue
        was_bad = bool(prev and prev["alerted"])
        if st == "ok":
            if was_bad:
                msg = (f"✅ {c['title']}: восстановилось через {_dur(now - prev['since'])}"
                       + (f"\n{c['detail']}" if "\n" in c["detail"] else f" — {c['detail']}")
                       + f"\n🕒 закрыто {_hm(now, now)} · была открыта с {_hm(prev['since'], now)}")
                store.watch_log_add(c["key"], c["grp"], c["title"], "ok", f"восстановилось через {_dur(now - prev['since'])}")
                events.append(("ok", c, msg))
            since = prev["since"] if prev and prev["status"] == "ok" else now
            store.watch_put(c["key"], c["grp"], c["title"], "ok", c["detail"], since, 0, False, c.get("value"))
            continue
        fails = (prev["fails"] if prev and prev["status"] != "ok" else 0) + 1
        since = prev["since"] if prev and prev["status"] not in ("ok", "unknown") else now
        alerted = was_bad
        worse = was_bad and prev["status"] == "warn" and st == "bad"
        if (fails >= DOWN_AFTER and not alerted) or worse:
            alerted = True
            icon = "🔴" if st == "bad" else "⚠"
            msg = f"{icon} {c['title']}" + (f"\n{c['detail']}" if "\n" in c["detail"] else f": {c['detail']}")
            msg += "\n" + ("⬆ стало хуже " + _hm(now, now) if worse else _when_opened(c, since, now))
            store.watch_log_add(c["key"], c["grp"], c["title"], st, c["detail"])
            events.append((st, c, msg))
        store.watch_put(c["key"], c["grp"], c["title"], st, c["detail"], since, fails, alerted, c.get("value"))
    for st, c, msg in events:
        rule = GROUPS.get(c["grp"], (None, None, None))[2]
        if rule is None:
            continue                                  # devices: the scanner already raised its own alert
        if st == "ok":
            if rules.get(rule, True):
                store.add_event("system", msg)
                notify.send("🛡 Network Monitoring System · дозор\n" + msg)
        else:
            notify.alert(rule, msg)
    return events


# A group counts as «answered this round» when its collector really measured something. For the router
# that means the SSH read worked: otherwise the only fresh check is «роутер не отвечает», and the
# stored ones must stay as they are.
GATE = {"router": "rt.reach"}
# produced once an hour, so their absence on the other rounds means nothing
PERIODIC = {"rt.lansec", "rt.beacons"}
GONE = {"routing": "в маршрутизации роутера этого больше нет",
        "router": "на роутере этого больше нет", "wifi": "этой сети больше нет в настройках",
        "lan": "проверка больше не выполняется", "pc": "проверка больше не выполняется",
        "internet": "проверка больше не выполняется"}


def retired(checks, seen, now):
    """A check that is no longer produced — a node or section taken out of the routing, a removed
    tunnel, a Wi-Fi name deleted from the settings — must leave at once, not linger as «сбой» until it
    goes stale (and come back from the database after a restart). Only in groups that answered this
    round: «could not read» produces nothing, and then nothing is touched."""
    by = {c["key"]: c for c in checks}
    answered = set()
    for grp in GROUPS:
        gate = GATE.get(grp)
        if gate:
            if by.get(gate, {}).get("status") == "ok":
                answered.add(grp)
        elif any(c["grp"] == grp and c["status"] != "unknown" for c in checks):
            answered.add(grp)
    gone = [w for w in store.watch_all()
            if w["grp"] in answered and w["key"] not in seen and w["key"] not in PERIODIC]
    for w in gone:
        if w["alerted"] and w["status"] in ("bad", "warn"):
            store.watch_log_add(w["key"], w["grp"], w["title"], "ok", f"снято {_hm(now, now)}: {GONE.get(w['grp'], 'проверки больше нет')}")
    return [w["key"] for w in gone]


def run_once(net_id=None, own_ssids=None, wifi_password=None):
    """One full round. Collectors are independent: a failing one does not stop the others."""
    with _lock:
        _state.update(running=True, last_start=time.time())
        now = time.time()
        gap = now - (_state["last_end"] or now)
        interval = settings.load()["watch"]["interval"]
        if _state["last_end"] and gap > max(3 * interval, 900):
            store.watch_log_add("watch.gap", "pc", "Дозор не работал", "warn",
                                f"перерыв {_dur(gap)} — ПК спал или Bjorn был остановлен")
            store.add_event("system", f"💤 Дозор не работал {_dur(gap)} (ПК спал?)")
        rn = _state["round"]
        jobs = [internet_checks, lambda: router_checks(rn), routing_checks,
                lambda: lan_checks(net_id), lambda: _wrap(guard.pc_checks(), 'pc'),
                lambda: _wrap(guard.wifi_checks(own_ssids, wifi_password), 'wifi')]
        checks = []
        with ThreadPoolExecutor(max_workers=len(jobs)) as ex:
            for f in [ex.submit(j) for j in jobs]:
                try:
                    checks.extend(f.result(timeout=240))
                except Exception as e:
                    store.add_event("error", f"дозор: {type(e).__name__}: {e}")
        pats = _patterns()
        checks = [c for c in checks if not _ignored(c, pats)]
        # a check the owner has just put on the ignore list must leave the screen now, not when it goes stale
        hushed = [w["key"] for w in store.watch_all() if _ignored(w, pats)]
        if hushed:
            store.watch_drop(hushed)
        events = apply(checks, now)
        # checks that stopped being produced (a section was removed, the router is switched off in settings)
        stale = [w["key"] for w in store.watch_all() if now - (w["last_ts"] or 0) > max(6 * interval, 7200)]
        # «не удалось измерить» that is no longer produced has nothing to say (e.g. the hint to fill in a setting)
        seen = {c["key"] for c in checks}
        stale += retired(checks, seen, now)
        stale += [w["key"] for w in store.watch_all() if w["status"] == "unknown" and w["key"] not in seen]
        if stale:
            store.watch_drop(stale)
        _state.update(running=False, last_end=time.time(), round=rn + 1, took=round(time.time() - now, 1))
        journal.write(store.data_dir(), "ТАЙМИНГ", timing_line(checks, rn + 1, _state["took"]))
        _maybe_summary()
        return events


def snapshot():
    """Current state of every check, grouped, plus counters — for the UI."""
    rows = store.watch_all()
    groups = []
    for gid, (icon, title, _rule) in GROUPS.items():
        items = [r for r in rows if r["grp"] == gid]
        if not items:
            continue
        order = {"bad": 0, "warn": 1, "unknown": 2, "ok": 3}
        items.sort(key=lambda r: (order.get(r["status"], 4), r["title"]))
        groups.append({"id": gid, "icon": icon, "title": title, "items": items,
                       "bad": sum(1 for r in items if r["status"] == "bad"),
                       "warn": sum(1 for r in items if r["status"] == "warn"),
                       "ok": sum(1 for r in items if r["status"] == "ok")})
    return {"groups": groups, "state": dict(_state),
            "bad": sum(g["bad"] for g in groups), "warn": sum(g["warn"] for g in groups),
            "ok": sum(g["ok"] for g in groups), "interval": settings.load()["watch"]["interval"],
            "enabled": settings.load()["watch"]["enabled"]}


def summary(hours=12):
    """Plain-text report of what happened in the last N hours: incidents with times and what is still broken."""
    since = time.time() - hours * 3600
    log = list(reversed(store.watch_log_since(since)))
    snap = snapshot()
    fmt = lambda ts: time.strftime("%d.%m %H:%M", time.localtime(ts))
    lines = [f"🌙 Network Monitoring System · дозор за {hours} ч (с {fmt(since)})",
             f"Проверок: {snap['ok'] + snap['warn'] + snap['bad']} · в порядке {snap['ok']} · предупреждений {snap['warn']} · сбоев {snap['bad']}"]
    broke = [e for e in log if e["status"] in ("bad", "warn")]
    if not log:
        lines.append("За это время ничего не менялось: ни сбоев, ни восстановлений.")
    else:
        lines.append(f"Событий: {len(log)} (сбоев и предупреждений {len(broke)})")
        lines.append("")
        for e in log[-60:]:
            icon = {"bad": "🔴", "warn": "⚠", "ok": "✅"}.get(e["status"], "•")
            lines.append(f"{fmt(e['ts'])} {icon} {e['title']}: {e['detail']}")
    still = [r for g in snap["groups"] for r in g["items"] if r["status"] in ("bad", "warn") and r["alerted"]]
    if still:
        lines.append("")
        lines.append("Сейчас не в порядке:")
        for r in still[:30]:
            lines.append(f"{'🔴' if r['status'] == 'bad' else '⚠'} {r['title']} — {r['detail']} (уже {_dur(time.time() - r['since'])})")
    return "\n".join(lines)


def _maybe_summary():
    hour = settings.load()["watch"].get("summary_hour", -1)
    if hour is None or hour < 0:
        return
    lt = time.localtime()
    day = time.strftime("%Y-%m-%d", lt)
    if lt.tm_hour == hour and _state["last_summary_day"] != day:
        _state["last_summary_day"] = day
        text = summary(12)
        store.add_event("system", "🌙 Утренняя сводка дозора готова")
        notify.send(text)


# ---- keep the PC awake while on watch (Windows) -----------------------------------

_caffeinate = {"proc": None}


def keep_awake(on):
    """While the watch is on, ask the OS not to sleep (the display may still switch off).
    Windows: SetThreadExecutionState; macOS: `caffeinate -i` tied to this process (a closed lid
    still puts a MacBook to sleep unless it is on power with an external display — keep it open)."""
    if platform.system() == "Darwin":
        p = _caffeinate["proc"]
        running = p is not None and p.poll() is None
        try:
            if on and not running:
                import os
                import subprocess
                _caffeinate["proc"] = subprocess.Popen(["caffeinate", "-i", "-s", "-w", str(os.getpid())],
                                                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                                       stderr=subprocess.DEVNULL)
            elif not on and running:
                p.terminate()
        except Exception:
            pass
        return
    if not _IS_WIN:
        return
    try:
        import ctypes
        ES_CONTINUOUS, ES_SYSTEM_REQUIRED = 0x80000000, 0x00000001
        ctypes.windll.kernel32.SetThreadExecutionState(ES_CONTINUOUS | (ES_SYSTEM_REQUIRED if on else 0))
    except Exception:
        pass

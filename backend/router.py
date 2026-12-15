"""Read-only look at the home router (OpenWrt + ZeroBlock) over SSH.

Network Monitoring System never changes anything on the router. It can run only the fixed commands listed in
COMMANDS — reports and counters — against a private address, as the owner, by SSH key
(BatchMode: no password is ever asked for or stored). Nothing here takes text from the UI
into a remote command line.

What it reads:
  * `zb-lansec show` — the router-side security report of the home network: devices, access from the internet, router login, Wi-Fi,
    suspicious requests, unusual ports;
  * the Clash API of sing-box on the router (127.0.0.1:9090/proxies) — which node each
    routing section uses right now and which paths are alive;
  * a few health counters: sing-box running, memory, load, storage.
"""

import ipaddress
import json
import re
import shutil
import subprocess
import time

from . import lan, settings

# name -> remote command. Fixed strings only; every one of them just reads.
COMMANDS = {
    "lansec": "zb-lansec show",
    "proxies": "curl -s -m 6 http://127.0.0.1:9090/proxies",
    # zb-beacons: programs on home devices that call one host at an even interval
    "beacons": "zb-beacons show 24",
    # sing-box live connections: device, site, routing section, node, byte counters (backend/traffic.py)
    "live": "curl -s -m 8 http://127.0.0.1:9090/connections",
    # nlbwmon: bytes per device for the current month
    "nlbw": "nlbw -c csv -g ip -o -rx",
    # zb-traffic, cron every minute: device -> site -> bytes, running totals.
    # devsites — through the proxy (sing-box), devdirect — let out past the proxy (direct-out)
    "devsites": "cat /tmp/zb-traffic/devsites.tsv 2>/dev/null || cat /etc/zb-traffic/devsites.tsv 2>/dev/null; true",
    "devdirect": "cat /tmp/zb-traffic/devdirect.tsv 2>/dev/null || cat /etc/zb-traffic/devdirect.tsv 2>/dev/null; true",
    # bytes on the internet port since boot: «received sent» — the yardstick for nlbwmon
    "wan": "D=$(uci -q get network.wan.device); awk -v d=\"$D:\" '$1==d{print $2, $10}' /proc/net/dev",
    # zb-traffic month file: bytes per routing section, its nodes and sites
    "sections": "M=$(date +%Y-%m); cat /tmp/zb-traffic/$M.json 2>/dev/null || cat /etc/zb-traffic/$M.json 2>/dev/null; true",
    # urllogger journal summarised on the router: requests per (server, device, address, destination, protocol)
    "urls": ("awk -v OFS='\\t' 'NF>=7{split($4,s,\":\"); k=$7 OFS $3 OFS s[1] OFS $5 OFS $6; n[k]++;"
             " if(!(k in f)) f[k]=$1\" \"$2; l[k]=$1\" \"$2} END{for(k in n) print n[k], f[k], l[k], k}' /tmp/url.log"),
    # open connections with byte counters (nf_conntrack_acct): per (source, destination, port) — bytes out / in
    "conns": ("awk '{src=\"\";dst=\"\";dp=\"\";ob=0;rb=0;bc=0; for(i=1;i<=NF;i++){"
              " if($i~/^src=/&&src==\"\")src=substr($i,5); else if($i~/^dst=/&&dst==\"\")dst=substr($i,5);"
              " else if($i~/^dport=/&&dp==\"\")dp=substr($i,7); else if($i~/^bytes=/){bc++;"
              " if(bc==1)ob=substr($i,7); else if(bc==2)rb=substr($i,7)}}"
              " k=src\" \"dst\" \"dp; o[k]+=ob; r[k]+=rb; c[k]++} END{for(k in c) print k, c[k], o[k], r[k]}' /proc/net/nf_conntrack"),
    "health": (
        "echo sb=$(pidof sing-box >/dev/null && echo 1 || echo 0);"
        "echo zb=$(/etc/init.d/zeroblock status >/dev/null 2>&1 && echo 1 || echo 0);"
        "echo nft=$(nft list tables 2>/dev/null | grep -ci zeroblock);"
        "echo load=$(cut -d' ' -f1 /proc/loadavg);"
        "echo mem=$(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo);"
        "echo up=$(cut -d. -f1 /proc/uptime);"
        "echo disk=$(df / 2>/dev/null | awk 'NR==2{print $5}');"
        "echo tmp=$(df /tmp 2>/dev/null | awk 'NR==2{print $5}');"
        "echo dup=$(logread 2>/dev/null | grep -c 'Duplicate community_list');"
        # real kills by the kernel only: nlbwmon logs «Netlink receive failure: Out of memory» every minute and it is noise
        "echo oom=$(logread 2>/dev/null | grep -ci -e oom-killer -e 'Killed process');"
        "echo sbfatal=$(logread -e sing-box 2>/dev/null | grep -ci 'fatal');"
        "echo dns=$(nslookup openwrt.org 127.0.0.1 >/dev/null 2>&1 && echo 1 || echo 0);"
        "echo cron=$(pidof crond >/dev/null && echo 1 || echo 0);"
        "echo ttyd=$(pidof ttyd >/dev/null && echo 1 || echo 0);"
        "echo wan=$(ping -c1 -W2 1.1.1.1 >/dev/null 2>&1 && echo 1 || echo 0);"
        "echo zberr=$(logread 2>/dev/null | grep zeroblock | grep -c daemon.err);"
        "echo sections=$(uci show zeroblock 2>/dev/null | grep -c '\\.enabled=.1.');"
        "echo cfgkb=$(( $(wc -c < /etc/config/zeroblock 2>/dev/null || echo 0) / 1024 ));"
        "echo baks=$(ls /root/zeroblock.bak-* 2>/dev/null | wc -l);"
        "echo nfqws=$(pidof nfqws2 >/dev/null && echo 1 || echo 0);"
        "echo awg=$(awg show all latest-handshakes 2>/dev/null | awk -v n=$(date +%s) '{printf \"%s:%d \", $1, ($3 > 0 ? n - $3 : -1)}')"
    ),
}

_USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_cache = {}     # name -> (ts, result)


def target():
    """(user, host, error). The host is the configured one or the gateway of the current network,
    and it must be a private address — Bjorn does not log in anywhere else."""
    s = settings.load()["router"]
    user = s.get("user") or "root"
    if not _USER_RE.match(user):
        return None, None, "недопустимое имя пользователя"
    host = (s.get("host") or "").strip()
    if not host:
        net = lan.current_network()
        host = (net or {}).get("gateway") or ""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None, None, "адрес роутера не задан (нужен IP, напр. 192.168.1.1)"
    if not ip.is_private or ip.is_loopback:
        return None, None, f"{host} — не адрес домашней сети"
    return user, str(ip), None


# The monitoring tools installed on the router next to ZeroBlock, each in
# its «show, send nothing» form. On demand from the UI; the text is shown on this computer only — it is
# not written to the log or to Telegram. name -> (button label, what it is, fixed remote command).
VIEWS = {
    "lansec": ("Безопасность сети", "zb-lansec show — устройства, доступ из интернета, вход в роутер, Wi‑Fi, подозрительные обращения", "zb-lansec show"),
    "beacons": ("Маячки", "zb-beacons show 24 — кто стучится на один адрес с ровным интервалом и что заблокировано", "zb-beacons show 24"),
    "probes": ("Зонды", "zb-beacons probes — кто стучится сейчас и журнал замеченных", "zb-beacons probes"),
    "urls": ("Сайты по устройствам", "zb-urls show 24 — топ сайтов по сети и по устройствам из urllogger", "zb-urls show 24"),
    "traffic": ("Трафик по секциям", "zb-traffic show — трафик секций ZeroBlock за месяц", "zb-traffic show"),
    "report": ("Отчёт роутера", "zb-report show — трафик, выходы, задержки (текст утреннего отчёта, без отправки)", "zb-report show"),
    "delay": ("Журнал задержек", "zb-delay status — период, размер и последняя запись журнала задержек", "zb-delay status"),
}


def view(name, max_age=60):
    """Run one of VIEWS and return its text. → {ok, text, error, ts, cmd}."""
    if name not in VIEWS:
        return {"ok": False, "text": "", "error": "неизвестная команда", "ts": time.time()}
    cmd = VIEWS[name][2]
    hit = _cache.get("view:" + name)
    if hit and hit[1]["ok"] and time.time() - hit[0] < max_age:
        return hit[1]
    res = _run(name, 120, cmd)
    out = res["out"].strip()
    if res["ok"] and (out == "not found" or (not out)):
        tool = cmd.split()[0]
        res = {"ok": False, "text": "", "ts": res["ts"], "cmd": cmd,
               "error": f"на роутере нет {tool}" if out else f"{tool} ничего не вывел"}
    else:
        res = {"ok": res["ok"], "text": out, "error": res["error"], "ts": res["ts"], "cmd": cmd}
    if res["ok"]:
        _cache["view:" + name] = (time.time(), res)
    return res


# The one thing that is not a read: ask the router to send one of ITS OWN reports to Telegram now —
# the same `zb-tgcmd bg <name>` its LuCI buttons run. The router collects
# the report on copies of its snapshots and sends it with its own bot; no setting changes, and
# Bjorn's token is not involved. name -> (button label, fixed remote command).
REPORTS = {
    "beacons": ("Маячки и блокировки", "zb-tgcmd bg beacons"),
    "probes": ("Зонды", "zb-tgcmd bg probes"),
    "lansec": ("Безопасность сети", "zb-tgcmd bg lansec"),
    "report": ("Отчёт роутера", "zb-tgcmd bg report"),
}


def _bytes(v):
    """zb-traffic keeps a node's or a site's bytes as one number (both ways); older files had {up, down}."""
    if isinstance(v, dict):
        return int(v.get("up") or 0) + int(v.get("down") or 0)
    try:
        return int(v or 0)
    except (TypeError, ValueError):
        return 0


def section_traffic(max_age=300):
    """zb-traffic month file → {ok, since, updated, up, down, sections:[{name, up, down, nodes:[…], hosts:[…]}]}.
    Node names lose their address (short())."""
    r = run("sections", timeout=30, max_age=max_age)
    if not r["ok"]:
        return {"ok": False, "error": r["error"]}
    try:
        d = json.loads(r["out"] or "{}")
    except ValueError:
        return {"ok": False, "error": "файл трафика секций не читается"}
    if not d.get("sections"):
        return {"ok": False, "error": "на роутере нет учёта трафика по секциям (zb-traffic)"}
    secs = []
    for name, s in d["sections"].items():
        nodes = {}
        for n, v in (s.get("nodes") or {}).items():
            if "__section" in n:
                continue
            k = short(n)
            nodes[k] = nodes.get(k, 0) + _bytes(v)
        hosts = sorted(((h, _bytes(v)) for h, v in (s.get("hosts") or {}).items()
                        if not re.match(r"^\d+\.\d+\.\d+\.\d+$", h)), key=lambda x: -x[1])
        secs.append({"name": name.replace("__section", ""), "up": int(s.get("up") or 0), "down": int(s.get("down") or 0),
                     "nodes": [{"name": k, "bytes": v} for k, v in sorted(nodes.items(), key=lambda kv: -kv[1])],
                     "hosts": [{"host": h, "bytes": b} for h, b in hosts[:25]], "host_count": len(hosts)})
    secs.sort(key=lambda s: -(s["up"] + s["down"]))
    tot = d.get("total") or {}
    return {"ok": True, "since": d.get("since"), "updated": d.get("updated"), "up": int(tot.get("up") or 0),
            "down": int(tot.get("down") or 0), "sections": secs}


def send_report(name):
    """Ask the router to send its report. → {ok, error, note}."""
    if name not in REPORTS:
        return {"ok": False, "error": "неизвестный отчёт"}
    res = _run(name, 20, REPORTS[name][1])
    if not res["ok"]:
        return {"ok": False, "error": res["error"]}
    out = res["out"].strip()
    if "запущено" in out:
        return {"ok": True, "error": None, "note": "роутер собирает отчёт и пришлёт его в Telegram"}
    if "not found" in out or not out:
        return {"ok": False, "error": "на роутере нет zb-tgcmd — отчёты по запросу там не установлены"}
    return {"ok": False, "error": out.splitlines()[-1][:200]}


def run(name, timeout=45, max_age=0):
    """Run one of COMMANDS. → {ok, out, error, ts}. max_age>0 reuses a recent result."""
    if name not in COMMANDS:
        return {"ok": False, "out": "", "error": "неизвестная команда", "ts": time.time()}
    hit = _cache.get(name)
    if hit and max_age and hit[1]["ok"] and time.time() - hit[0] < max_age:      # failures are never reused
        return hit[1]
    res = _run(name, timeout)
    _cache[name] = (time.time(), res)
    return res


def _run(name, timeout, command=None):
    now = time.time()
    if not settings.load()["router"].get("enabled"):
        return {"ok": False, "out": "", "error": "чтение роутера выключено в настройках", "ts": now}
    user, host, err = target()
    if err:
        return {"ok": False, "out": "", "error": err, "ts": now}
    ssh = shutil.which("ssh")
    if not ssh:
        return {"ok": False, "out": "", "error": "на этом ПК нет ssh (OpenSSH-клиент)", "ts": now}
    cmd = [ssh, "-o", "BatchMode=yes", "-o", "ConnectTimeout=7", "-o", "LogLevel=ERROR",
           "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=2",
           f"{user}@{host}", command or COMMANDS[name]]
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return {"ok": False, "out": "", "error": f"роутер не ответил за {timeout} с", "ts": now}
    except OSError as e:
        return {"ok": False, "out": "", "error": f"ssh не запустился: {e}", "ts": now}
    out = r.stdout.decode("utf-8", "replace")
    if r.returncode != 0 and not out.strip():
        if command and b"not found" in r.stderr:
            return {"ok": True, "out": "not found", "error": None, "ts": now}
        return {"ok": False, "out": "", "error": explain_ssh(r.stderr.decode("utf-8", "replace")), "ts": now}
    return {"ok": True, "out": out, "error": None, "ts": now}


def explain_ssh(stderr):
    low = stderr.lower()
    if "permission denied" in low:
        # OpenWrt/dropbear keeps root's keys in /etc/dropbear/authorized_keys — ssh-copy-id writes elsewhere
        return ("роутер не пустил по ключу. Один раз выполни в Терминале (спросит пароль роутера): "
                "cat ~/.ssh/id_*.pub | ssh root@АДРЕС 'cat >> /etc/dropbear/authorized_keys && "
                "chmod 600 /etc/dropbear/authorized_keys' — паролей Bjorn не хранит")
    if "host key verification failed" in low or "authenticity" in low:
        return "ключ роутера ещё не подтверждён: один раз зайди на него вручную (ssh root@адрес) и ответь yes"
    if "timed out" in low or "no route" in low or "unreachable" in low:
        return "роутер недоступен по SSH (таймаут)"
    if "refused" in low:
        return "роутер отклонил SSH-соединение (порт 22 закрыт)"
    last = [l for l in stderr.strip().splitlines() if l.strip() and not l.startswith("**")]
    return ("ssh: " + last[-1].strip()[:160]) if last else "ssh завершился с ошибкой"


# ---- zb-lansec show ----------------------------------------------------------

_SECTION_ICONS = ("📱", "🌍", "🔐", "📶", "🕵", "🔌")


def parse_lansec(text):
    """`zb-lansec show` → {title, stamp, sections:[{icon,title,lines:[{level,text}]}], warnings, verdict}."""
    out = {"title": None, "stamp": None, "sections": [], "warnings": 0, "verdict": None}
    cur = None
    for raw in text.splitlines():
        line = raw.rstrip()
        s = line.strip()
        if not s:
            continue
        if s.startswith("🛡"):
            out["title"] = s.lstrip("🛡 ").strip()
            continue
        if "Итог:" in s:
            out["verdict"] = re.sub(r"^[✅⚠️\s]+", "", s)
            continue
        if s.startswith(_SECTION_ICONS):
            icon = next(i for i in _SECTION_ICONS if s.startswith(i))
            cur = {"icon": icon, "title": s[len(icon):].strip(), "lines": []}
            out["sections"].append(cur)
            continue
        if cur is None:
            if out["stamp"] is None:
                out["stamp"] = s
            continue
        if s.startswith("⚠"):
            out["warnings"] += 1
            cur["lines"].append({"level": "warn", "text": re.sub(r"^⚠️?\s*", "", s)})
        elif s.startswith("✅"):
            cur["lines"].append({"level": "ok", "text": s[1:].strip()})
        elif s.startswith("ℹ"):
            cur["lines"].append({"level": "info", "text": re.sub(r"^ℹ️?\s*", "", s)})
        else:
            # a detail line: belongs to the warning above it, if any
            lvl = "detail" if (cur["lines"] and cur["lines"][-1]["level"] in ("warn", "detail")
                               and line.startswith(" ")) else "info"
            cur["lines"].append({"level": lvl, "text": s})
    return out


def lansec(max_age=0):
    r = run("lansec", timeout=90, max_age=max_age)
    if not r["ok"]:
        return {"ok": False, "error": r["error"], "ts": r["ts"]}
    rep = parse_lansec(r["out"])
    if not rep["sections"]:
        return {"ok": False, "ts": r["ts"],
                "error": "на роутере нет zb-lansec"}
    rep.update(ok=True, ts=r["ts"])
    from . import history
    history.record_lansec(rep)
    return rep


# ---- routing sections (Clash API) ---------------------------------------------

_FLAGS = re.compile("[\U0001F1E6-\U0001F1FF]")
_GROUP_TYPES = ("URLTest", "Selector", "Fallback")


def short(name):
    """Path name without flags and without the node address."""
    return re.sub(r"_\d+\.\d+\.\d+\.\d+(-\d+)?$", "", _FLAGS.sub("", name))


def _delay(p):
    h = p.get("history") or []
    return h[-1].get("delay") or 0 if h else 0


def parse_proxies(data):
    """Clash API /proxies → routing sections with alive/total path counts.

    A path is «alive» when its latest URL test returned a delay. Names are shown as the router gives
    them, without addresses; nothing is read into them."""
    proxies = (data or {}).get("proxies") or {}
    groups = {n: p for n, p in proxies.items() if p.get("type") in _GROUP_TYPES and n != "GLOBAL"}

    def resolve(name, depth=0):
        p = proxies.get(name)
        while p and p.get("type") in _GROUP_TYPES and p.get("now") and depth < 6:
            name, p, depth = p["now"], proxies.get(p["now"]), depth + 1
        return name, p

    def leaves(name, seen=None):
        seen = seen if seen is not None else set()
        if name in seen:
            return []
        seen.add(name)
        p = proxies.get(name)
        if not p:
            return []
        if p.get("type") in _GROUP_TYPES:
            return [x for m in p.get("all") or [] for x in leaves(m, seen)]
        return [name]

    sections, paths = [], {}
    for name in groups:
        if not name.endswith("__section"):
            continue
        members = [m for m in leaves(name) if not m.startswith("direct")]
        for m in members:
            base = re.sub(r"-\d+$", "", m)                   # «…-2» — copy of the same path for another section
            paths[base] = max(paths.get(base, 0), _delay(proxies[m]))
        now, leaf = resolve(name)
        sections.append({"name": name[:-len("__section")], "now": short(now), "delay": _delay(leaf) if leaf else 0,
                         "alive": sum(1 for m in members if _delay(proxies[m]) > 0), "total": len(members)})
    return {"sections": sorted(sections, key=lambda s: s["name"]),
            "dead": sorted(short(b) for b, d in paths.items() if d <= 0), "paths": len(paths)}


def routing(max_age=0):
    r = run("proxies", timeout=25, max_age=max_age)
    if not r["ok"]:
        return {"ok": False, "error": r["error"], "ts": r["ts"]}
    try:
        data = json.loads(r["out"])
    except ValueError:
        return {"ok": False, "error": "Clash API роутера не ответил (sing-box не запущен?)", "ts": r["ts"]}
    rep = parse_proxies(data)
    rep.update(ok=True, ts=r["ts"])
    return rep


# ---- health counters ----------------------------------------------------------

def parse_health(text):
    out = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def health(max_age=0):
    r = run("health", timeout=40, max_age=max_age)
    if not r["ok"]:
        return {"ok": False, "error": r["error"], "ts": r["ts"]}
    h = parse_health(r["out"])
    h.update(ok=True, ts=r["ts"])
    return h


# ---- zb-beacons show: trackers on the owner's devices ----------------------------

def describe_beacon(b, t=None, warned=None):
    """One beacon as a readable block: from which device, where to, how much, and a reasoned guess
    at what it sends. b — parse_beacon_item(); t — trace() for its domain (optional)."""
    from . import classify
    who = b["about"] or classify.owner(b["domain"])
    lines = [f"• {b['domain']}  ← адрес сервера, на который стучится устройство",
             "   чей это сервер: " + (who if who else "не опознан — известного владельца у имени нет")]
    devs = (t or {}).get("devices") or ([{"name": b["device"], "ip": None}] if b["device"] else [])
    for dv in devs[:3]:
        g = classify.device_guess(dv.get("name"), domains=[b["domain"]],
                                  router_side=classify.is_router_name(dv.get("name")))
        lines.append(f"   какое устройство стучится: {g['icon']} {dv.get('name') or 'без имени'}"
                     + (f" (в домашней сети {dv['ip']})" if dv.get("ip") else "") + f" — похоже на {g['label']}")
        if g["type"] == "router" and (warned is None or dv.get("name") not in warned):
            if warned is not None:
                warned.add(dv.get("name"))
            lines.append("   ⚠ это второй роутер: за ним прячутся его телефоны и ноутбуки — какой именно, "
                         "отсюда не видно. Переведи его в режим точки доступа, и они станут видны по отдельности")
    if t and t.get("dests"):
        d0 = t["dests"][0]
        enc = "HTTPS — содержимое зашифровано, видно только имя сервера" if "SSL" in d0["proto"].upper() \
            else "HTTP без шифрования — адреса запросов видны"
        more = f" и ещё {len(t['dests']) - 1}" if len(t["dests"]) > 1 else ""
        lines.append(f"   IP сервера в интернете: {d0['dst']}, порт {d0['port']}{more} · {enc}")
    when = " · ".join(x for x in (b["period"], b["count"], f"последний {b['last']}" if b["last"] else None) if x)
    if t:
        vol = (f"↑ {classify.human(t['up'])} ↓ {classify.human(t['down'])} по открытым сейчас соединениям"
               if t["up"] or t["down"] else "открытых соединений сейчас нет")
        lines.append(f"   сколько раз: {t['n']} обращений за сутки · {vol}")
    if when:
        lines.append(f"   как часто: {when}")
    if t and t.get("paths"):
        lines.append("   видимые адреса: " + ", ".join(t["paths"][:4]))
    g = classify.guess(b["domain"], proto=(t or {}).get("dests", [{}])[0].get("proto") if t and t.get("dests") else None,
                       up=(t or {}).get("up"), down=(t or {}).get("down"), period=b["period"],
                       device=(devs[0].get("name") if devs else None), paths=(t or {}).get("paths") or ())
    lines.append(f"   что, вероятно, передаёт — предположение ({g['confidence']} уверенность): {g['title']} — " + "; ".join(g["data"]))
    lines.append("   почему так думаю: " + "; ".join(g["why"]))
    lines.append("   что это значит: не взлом и не чужой в сети — программа на самом устройстве сама, без участия человека, "
                 "регулярно отмечается на этом сервере. Мешает — адрес можно заблокировать на роутере; "
                 "не мешает — пометить известным, и он уйдёт из тревог")
    return "\n".join(lines)


def parse_beacons(text):
    """→ {title, sections:[{icon,title,items:[…]}], foreign:[…], blocked_leak: bool}.
    «Чужие» are the sections 🎯 (активно трекают) and 🆕 (новые) that have entries; a block that no
    longer holds («держат 1 из 2») is reported too."""
    out = {"title": None, "sections": [], "foreign": [], "blocked_leak": False}
    cur = None
    for raw in text.splitlines():
        s = raw.strip()
        if not s:
            continue
        if s.startswith("•"):
            if cur is not None:
                cur["items"].append(s.lstrip("• ").strip())
            continue
        if s.startswith("📡"):
            out["title"] = s.lstrip("📡 ").strip()
            continue
        icon = s[0]
        if icon in "🎯🆕👁✅🔒":
            cur = {"icon": icon, "title": s[1:].lstrip("\ufe0f ").strip(), "items": []}
            out["sections"].append(cur)
            m = re.search(r"держат (\d+) из (\d+)", s)
            if m and m.group(1) != m.group(2):
                out["blocked_leak"] = True
    for sec in out["sections"]:
        if sec["icon"] in "🎯🆕":
            out["foreign"].extend(i.split(" — ")[0] for i in sec["items"])
    return out


def lansec_lines(rep, ignore=()):
    """Warnings of a zb-lansec report as a readable list: a heading per warning, its detail lines
    as bullets («Router-2:» becomes a device sub-heading). → (lines, number_of_warnings)."""
    lines, n = [], 0
    for sec in rep.get("sections", []):
        for i, l in enumerate(sec["lines"]):
            if l["level"] != "warn" or any(p in l["text"].lower() for p in ignore):
                continue
            n += 1
            head = l["text"].rstrip(": ").strip()
            tail = []
            for d in sec["lines"][i + 1:]:
                if d["level"] in ("warn", "ok"):
                    break
                tail.append(d["text"].strip())
            if tail and all("→" in t for t in tail):          # «Mac → ip:port — N соед.» grouped by device
                by = {}
                for t in tail:
                    src, _, dst = t.partition("→")
                    by.setdefault(src.strip(), []).append(dst.strip())
                tail = [x for src, dsts in by.items() for x in [f"{src}:"] + dsts]
            if head in ("есть", "") or head[0].isdigit():
                lines.append(f"{sec['icon']} {sec['title']}" + (f": {head}" if head[0:1].isdigit() else "") + ":")
            else:
                lines.append(f"{sec['icon']} {sec['title']}: {head}")
            for t in tail:
                lines.append(f"📱 {t.rstrip(':')}:" if t.endswith(":") else f"   • {t}")
    return lines, n


def known_names(max_age=3600):
    """IP → device name from the router's own device list (DHCP names) in the last cached report.
    Never runs SSH itself: only what a recent report already brought."""
    hit = _cache.get("lansec")
    if not hit or not hit[1].get("ok") or time.time() - hit[0] > max_age:
        return {}
    names = {}
    for sec in parse_lansec(hit[1]["out"])["sections"]:
        if sec["title"].startswith("Устройства"):
            for l in sec["lines"]:
                name, _, ip = l["text"].rpartition(" · ")
                if name and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", ip.strip()):
                    names[ip.strip()] = name.strip()
    return names


_COUNT = re.compile(r"^\d+ раз(а)?$")


def parse_beacon_item(text):
    """One zb-beacons line → {domain, device, period, count, last, about}.
    The router writes fields in different orders («domain — device · period · …» and
    «domain — period · N раз · device · последний … · описание»), so classify each field."""
    domain, _, rest = text.partition(" — ")
    out = {"domain": domain.strip(), "device": None, "period": None, "count": None, "last": None, "about": None}
    other = []
    for t in (x.strip() for x in rest.split(" · ") if x.strip()):
        if t.startswith("раз в") and not out["period"]:
            out["period"] = t
        elif _COUNT.match(t) and not out["count"]:
            out["count"] = t
        elif t.startswith("последний") and not out["last"]:
            out["last"] = t.replace("последний", "").strip()
        elif t == "без метки":
            continue
        elif not out["device"] and re.fullmatch(r"[\w.\-]+", t) and not out["about"]:
            out["device"] = t
        else:
            other.append(t)
    out["about"] = " · ".join(other) or None
    return out


def parse_urls(text):
    """«urls» output → list of {n, first, last, host, path, device, ip, dst, dport, proto}."""
    rows = []
    for line in text.splitlines():
        p = line.split("\t")
        if len(p) < 8:
            continue
        host, _, path = p[3].partition("/")
        dst, _, dport = p[6].rpartition(":")
        rows.append({"n": int(p[0] or 0), "first": p[1], "last": p[2], "host": host.lower(),
                     "path": "/" + path if path else "", "device": None if p[4] in ("*", "") else p[4],
                     "ip": p[5], "dst": dst, "dport": dport, "proto": p[7].strip("()")})
    return rows


def parse_conns(text):
    """«conns» output → {(src, dst, dport): (connections, bytes_out, bytes_in)}."""
    out = {}
    for line in text.splitlines():
        p = line.split()
        if len(p) == 6:
            out[(p[0], p[1], p[2])] = (int(p[3]), int(p[4]), int(p[5]))
        elif len(p) == 5:                     # no port (icmp)
            out[(p[0], p[1], "")] = (int(p[2]), int(p[3]), int(p[4]))
    return out


def trace(domains, max_age=600, fetch=True):
    """Where each domain's traffic comes from and how much of it there is.
    → {domain: {devices:[{name, ip}], dests:[{dst, port, proto, n}], n, first, last, paths:[…], up, down,
                behind_router: bool}}. fetch=False — only what is already cached (never waits for SSH)."""
    def get(name):
        if fetch:
            r = run(name, timeout=60, max_age=max_age)
            return r["out"] if r["ok"] else None
        hit = _cache.get(name)
        return hit[1]["out"] if hit and hit[1].get("ok") else None
    urls_txt = get("urls")
    if urls_txt is None:
        return {}
    rows = parse_urls(urls_txt)
    conns = parse_conns(get("conns") or "")
    names = known_names(max_age=86400)
    try:
        from . import store
        for h in store.all_hosts():
            if h.get("ip") and h["ip"] not in names and (h.get("name") or h.get("hostname")):
                names[h["ip"]] = h.get("name") or h.get("hostname")
    except Exception:
        pass
    out = {}
    for d in {x.lower() for x in domains}:
        mine = [r for r in rows if r["host"] == d]
        if not mine:
            continue
        devs, dests, paths = {}, {}, []
        for r in mine:
            devs.setdefault(r["ip"], r["device"] or names.get(r["ip"]))
            k = (r["dst"], r["dport"], r["proto"])
            dests[k] = dests.get(k, 0) + r["n"]
            if r["path"] and r["path"] not in paths:
                paths.append(r["path"])
        up = down = 0
        for (src, dst, port), (_c, ob, ib) in conns.items():
            if src in devs and any(dst == k[0] and port == k[1] for k in dests):
                up += ob
                down += ib
        out[d] = {"devices": [{"ip": ip, "name": nm} for ip, nm in devs.items()],
                  "dests": [{"dst": k[0], "port": k[1], "proto": k[2], "n": n} for k, n in
                            sorted(dests.items(), key=lambda x: -x[1])],
                  "n": sum(r["n"] for r in mine), "first": min(r["first"] for r in mine),
                  "last": max(r["last"] for r in mine), "paths": paths[:8], "up": up, "down": down}
    return out


def domains_by_ip(max_age=3600):
    """IP → set of servers it talked to, from the cached urllogger summary (for device-type guesses)."""
    hit = _cache.get("urls")
    if not hit or not hit[1].get("ok") or time.time() - hit[0] > max_age:
        return {}
    out = {}
    for r in parse_urls(hit[1]["out"]):
        out.setdefault(r["ip"], set()).add(r["host"])
    return out


def beacon_lines(rep, icons="🎯🆕", traces=None):
    """Readable list of the beacons in the given sections, one block per domain (no repeats):
    «• domain» / «   device · how often · how many · last» / «   что это: …»."""
    names = {"🎯": "Маячки — программы, которые сами стучатся на сервер статистики", "🆕": "Новые маячки, ещё без метки", "👁": "Под наблюдением",
             "✅": "Известные", "🔒": "Заблокированы"}
    lines, seen, warned = [], set(), set()
    for sec in rep.get("sections", []):
        if sec["icon"] not in icons or not sec["items"]:
            continue
        block = []
        for item in sec["items"]:
            b = parse_beacon_item(item)
            if b["domain"] in seen:
                continue
            seen.add(b["domain"])
            block.append(describe_beacon(b, (traces or {}).get(b["domain"].lower()), warned))
        if block:
            lines.append(f"{sec['icon']} {names.get(sec['icon'], sec['title'])} ({len(block)}):")
            lines.extend(block)
    return lines


_last_good = {}      # name -> (ts, result): the last successful run, for a script that fails now and then


def beacons(max_age=0):
    r = run("beacons", timeout=90, max_age=max_age)
    if not r["ok"]:
        good = _last_good.get("beacons")
        if good and time.time() - good[0] < 86400:
            # zb-beacons on the router fails at 08:00–09:59 («08» is octal to the shell) — keep the last good list
            rep = parse_beacons(good[1]["out"])
            rep.update(ok=True, ts=good[1]["ts"], stale=True, stale_error=r["error"])
            return rep
        return {"ok": False, "error": r["error"], "ts": r["ts"]}
    rep = parse_beacons(r["out"])
    if not rep["sections"]:
        return {"ok": False, "error": "на роутере нет zb-beacons или журнал пуст", "ts": r["ts"]}
    rep.update(ok=True, ts=r["ts"])
    _last_good["beacons"] = (time.time(), r)
    from . import history
    history.record_beacons(rep)
    return rep

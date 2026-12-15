"""History of everything Bjorn has found.

Two tables in the same data/bjorn.db:
  finds     — a catalog: one row per thing ever found (Wi-Fi point, device, open port, beacon,
              unusual connection, contact from the router's report, alert) with first/last seen,
              how many times it was seen and whether it is present now;
  find_log  — a timeline of what happened to those things: new, came back, gone, port opened/closed.

Nothing here deletes history: forgetting a device in the UI removes it from the device list,
the history of it stays.
"""

import json
import threading
import time

from . import store

KINDS = {
    "network": "Wi‑Fi точка",
    "device":  "Устройство",
    "port":    "Открытый порт",
    "beacon":  "Маячок",
    "conn":    "Необычное соединение",
    "contact": "Обращение наружу",
    "alert":   "Тревога",
}
ACTIONS = {"new": "новое", "back": "вернулось", "gone": "пропало", "opened": "открылся",
           "closed": "закрылся", "alert": "тревога", "changed": "изменилось"}

GONE_AFTER = 30 * 60        # a device not seen for this long is «пропало» (pings miss sleeping phones)
BACK_AFTER = 30 * 60        # …and seen again after such a gap is «вернулось»

_lock = threading.Lock()
_last_report_ts = {}        # router report source -> ts already recorded (reports are cached)

# finds worth telling the owner about, sent to Telegram in one message per minute (see flush())
ICONS = {"network": "📶", "device": "📱", "port": "🔓", "beacon": "📡", "conn": "🔌", "contact": "🕵", "alert": "🚨"}
_pending = []
_pending_lock = threading.Lock()


def _tell(kind, action, title, detail=""):
    with _pending_lock:
        if len(_pending) < 300:
            _pending.append((kind, action, title, detail))


def _has_any(kind):
    with store._lock, store._conn() as c:
        return c.execute("SELECT 1 FROM finds WHERE kind=? LIMIT 1", (kind,)).fetchone() is not None


def flush():
    """Send what was found since the last flush as one Telegram message (rule «finds»).
    Returns the text that was sent, or None."""
    from . import notify, settings          # late import: notify records alerts into history
    with _pending_lock:
        items = list(_pending)
        _pending.clear()
    rules = settings.load()["rules"]
    items = [i for i in items if rules.get("finds", True) and (i[0] != "network" or rules.get("finds_wifi", False))]
    if not items:
        return None
    heads = {("device", "new"): "📱 Новые устройства", ("device", "back"): "📱 Вернулись в сеть",
             ("port", "opened"): "🔓 Открылись порты", ("port", "new"): "🔓 Открытые порты",
             ("conn", "new"): "🔌 Новые соединения на необычные порты", ("beacon", "new"): "📡 Новые маячки",
             ("contact", "new"): "🕵 Подозрительные обращения наружу", ("network", "new"): "📶 Новые Wi‑Fi точки рядом"}
    groups = {}
    for kind, action, title, detail in items:
        groups.setdefault((kind, action), []).append((title, detail))
    lines, shown = [], 0
    for (kind, action), rows in groups.items():
        lines.append(f"\n{heads.get((kind, action), ICONS.get(kind, '•') + ' ' + KINDS.get(kind, kind))} ({len(rows)}):")
        for title, detail in rows[:15]:
            if kind == "beacon":                 # detail is «group · domain — …»: show it as fields
                from . import router
                b = router.parse_beacon_item(detail.split(" · ", 1)[-1])
                meta = " · ".join(x for x in (b["device"], b["period"], b["count"]) if x)
                lines.append(f"• {title}" + (f"\n   {meta}" if meta else "") + f"\n   что это: {b['about'] or 'не опознано'}")
            elif kind == "conn":
                lines.append(f"• {title}")
            else:
                lines.append(f"• {title}" + (f"\n   {detail}" if detail and detail != title else ""))
        if len(rows) > 15:
            lines.append(f"   …и ещё {len(rows) - 15}")
        shown += len(rows)
    text = "🛡 Network Monitoring System · находки" + "\n".join(lines)
    notify.send(text)
    return text


def init():
    with store._lock, store._conn() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS finds (
                kind TEXT, key TEXT, title TEXT, detail TEXT, net_id TEXT,
                first_ts REAL, last_ts REAL, seen INTEGER DEFAULT 1, state TEXT DEFAULT 'present',
                PRIMARY KEY (kind, key)
            );
            CREATE TABLE IF NOT EXISTS find_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL, kind TEXT, key TEXT, action TEXT, title TEXT, detail TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_find_log_ts ON find_log(ts);
            CREATE INDEX IF NOT EXISTS idx_finds_last ON finds(last_ts);
            """
        )
    _backfill()


def _backfill():
    """First run: what the old tables already know becomes history, with its real dates."""
    with store._lock, store._conn() as c:
        if c.execute("SELECT 1 FROM finds LIMIT 1").fetchone():
            return
        nets = c.execute("SELECT * FROM networks").fetchall()
        hosts = c.execute("SELECT * FROM hosts").fetchall()
        for n in nets:
            title, detail = _net_text(dict(n))
            seen = c.execute("SELECT COUNT(*) AS k FROM readings WHERE bssid=?", (n["bssid"],)).fetchone()["k"]
            c.execute("INSERT OR IGNORE INTO finds VALUES(?,?,?,?,?,?,?,?,?)",
                      ("network", n["bssid"], title, detail, None, n["first_seen"], n["last_seen"], max(1, seen), "present"))
            c.execute("INSERT INTO find_log(ts,kind,key,action,title,detail) VALUES(?,?,?,?,?,?)",
                      (n["first_seen"], "network", n["bssid"], "new", title, detail))
        for h in hosts:
            h = dict(h)
            title, detail = _host_text(h)
            c.execute("INSERT OR IGNORE INTO finds VALUES(?,?,?,?,?,?,?,?,?)",
                      ("device", h["mac"], title, detail, h.get("net_id"), h["first_seen"], h["last_seen"], 1, "present"))
            c.execute("INSERT INTO find_log(ts,kind,key,action,title,detail) VALUES(?,?,?,?,?,?)",
                      (h["first_seen"], "device", h["mac"], "new", title, detail))
            for p in json.loads(h.get("ports") or "[]") or []:
                key = f"{h['mac']}:{p['port']}"
                c.execute("INSERT OR IGNORE INTO finds VALUES(?,?,?,?,?,?,?,?,?)",
                          ("port", key, f"{title}: {p['port']} {p.get('service', '')}".strip(), p.get("note") or "",
                           h.get("net_id"), h.get("ports_ts") or h["last_seen"], h.get("ports_ts") or h["last_seen"],
                           1, "present"))


def _net_text(n):
    title = n.get("ssid") or "(скрытая сеть)"
    bits = [n.get("bssid"), n.get("band"), f"ch {n['channel']}" if n.get("channel") else None, n.get("auth")]
    return title, " · ".join(b for b in bits if b)


def _host_text(h):
    title = h.get("name") or h.get("hostname") or h.get("ip") or h.get("mac")
    bits = [h.get("ip"), h.get("mac"), "случайный MAC" if h.get("random_mac") else None]
    return title, " · ".join(b for b in bits if b)


def _log(c, ts, kind, key, action, title, detail):
    c.execute("INSERT INTO find_log(ts,kind,key,action,title,detail) VALUES(?,?,?,?,?,?)",
              (ts, kind, key, action, title, detail))


def sighting(kind, key, title, detail="", net_id=None, ts=None, log_new=True, tell=False):
    """Something was seen now. Logs «new» the first time and «вернулось» after it had gone.
    tell=True also queues a «new» find for Telegram."""
    ts = ts or time.time()
    with _lock, store._lock, store._conn() as c:
        row = c.execute("SELECT * FROM finds WHERE kind=? AND key=?", (kind, key)).fetchone()
        if row is None:
            c.execute("INSERT INTO finds VALUES(?,?,?,?,?,?,?,?,?)",
                      (kind, key, title, detail, net_id, ts, ts, 1, "present"))
            if log_new:
                _log(c, ts, kind, key, "new", title, detail)
            if tell:
                _tell(kind, "new", title, detail)
            return "new"
        action = None
        if row["state"] == "gone" and ts - (row["last_ts"] or 0) >= BACK_AFTER:
            action = "back"
            _log(c, ts, kind, key, "back", title, detail)
        c.execute("UPDATE finds SET title=?, detail=?, net_id=COALESCE(?, net_id), last_ts=?, seen=seen+1, "
                  "state='present' WHERE kind=? AND key=?", (title, detail, net_id, ts, kind, key))
        return action


def sweep_gone(kind, net_id, present_keys, now=None):
    """Mark things of one network that have not been seen for GONE_AFTER as «пропало»."""
    now = now or time.time()
    with _lock, store._lock, store._conn() as c:
        rows = c.execute("SELECT * FROM finds WHERE kind=? AND net_id IS ? AND state='present' AND last_ts < ?",
                         (kind, net_id, now - GONE_AFTER)).fetchall()
        for r in rows:
            if r["key"] in present_keys:
                continue
            c.execute("UPDATE finds SET state='gone' WHERE kind=? AND key=?", (kind, r["key"]))
            _log(c, r["last_ts"], kind, r["key"], "gone", r["title"], r["detail"])


def event(kind, key, action, title, detail="", net_id=None, ts=None, tell=False):
    """A change that is not a plain sighting: a port opened/closed, an alert."""
    ts = ts or time.time()
    state = "gone" if action == "closed" else "present"
    with _lock, store._lock, store._conn() as c:
        row = c.execute("SELECT seen FROM finds WHERE kind=? AND key=?", (kind, key)).fetchone()
        if row is None:
            c.execute("INSERT INTO finds VALUES(?,?,?,?,?,?,?,?,?)",
                      (kind, key, title, detail, net_id, ts, ts, 1, state))
        else:
            c.execute("UPDATE finds SET title=?, detail=?, last_ts=?, seen=seen+1, state=? WHERE kind=? AND key=?",
                      (title, detail, ts, state, kind, key))
        _log(c, ts, kind, key, action, title, detail)
    if tell:
        _tell(kind, action, title, detail)


# ---- recorders for each source ----------------------------------------------

def record_network(ap):
    title, detail = _net_text(ap)
    return sighting("network", ap["bssid"], title, detail, tell=True)


def record_devices(net_id, hosts_now, names, quiet=False):
    """hosts_now: [{mac, ip, hostname, random_mac}] from one device scan of net_id.
    quiet — the first census of a network: history yes, Telegram no."""
    present = set()
    for h in hosts_now:
        key = h.get("mac") or h.get("ip")
        if not key:
            continue
        present.add(key)
        title, detail = _host_text({**h, "name": names.get(key)})
        sighting("device", key, title, detail, net_id=net_id, tell=not quiet)
    if net_id:
        sweep_gone("device", net_id, present)


def record_ports(host, before, after):
    """Ports of one device: before is None when it was never checked (then everything is «new»)."""
    name = host.get("name") or host.get("hostname") or host.get("ip") or host["mac"]
    old = {p["port"]: p for p in (before or [])}
    new = {p["port"]: p for p in after}
    for port, p in new.items():
        key = f"{host['mac']}:{port}"
        title, detail = f"{name}: {port} {p.get('service', '')}".strip(), p.get("note") or ""
        if before is None:
            sighting("port", key, title, detail, net_id=host.get("net_id"))
        elif port not in old:
            event("port", key, "opened", title, detail, net_id=host.get("net_id"), tell=True)
        else:
            sighting("port", key, title, detail, net_id=host.get("net_id"))
    if before is not None:
        for port, p in old.items():
            if port not in new:
                event("port", f"{host['mac']}:{port}", "closed", f"{name}: {port} {p.get('service', '')}".strip(),
                      p.get("note") or "", net_id=host.get("net_id"))


def record_alert(text):
    key = text[:120]
    event("alert", key, "alert", text, "")


def record_lansec(rep):
    """The router's zb-lansec report: unusual connections and contacts to the outside."""
    if not rep.get("ok") or _last_report_ts.get("lansec") == rep.get("ts"):
        return
    _last_report_ts["lansec"] = rep.get("ts")
    quiet_conn, quiet_contact = not _has_any("conn"), not _has_any("contact")   # first report: no flood
    for s in rep.get("sections", []):
        title = s.get("title", "")
        for line in s.get("lines", []):
            text = line.get("text", "")
            if title.startswith("Соединения") and "→" in text:
                who, _, rest = text.partition("→")
                dst = rest.split(" — ")[0].strip()
                sighting("conn", f"{who.strip()}→{dst}", f"{who.strip()} → {dst}", text, tell=not quiet_conn)
            elif title.startswith("Подозрительные") and line.get("level") in ("ok", "warn") \
                    and not text.startswith("чужого не найдено"):
                head = text.split(" — ")[0].strip()
                sighting("contact", head, head, text,
                         tell=not quiet_contact and line.get("level") == "warn")


def record_beacons(rep):
    if not rep.get("ok") or _last_report_ts.get("beacons") == rep.get("ts"):
        return
    _last_report_ts["beacons"] = rep.get("ts")
    quiet = not _has_any("beacon")
    for s in rep.get("sections", []):
        group = s.get("title", "").split(" — ")[0]
        alarm = s.get("icon", "") in ("🎯", "🆕")          # foreign / new beacons, not the known ones
        for item in s.get("items", []):
            domain = item.split(" — ")[0].strip()
            sighting("beacon", domain, domain, f"{group} · {item}", tell=alarm and not quiet)


# ---- reading ----------------------------------------------------------------

def timeline(days=7, kind=None, q=None, limit=500):
    since = time.time() - days * 86400 if days else 0
    sql, args = "SELECT * FROM find_log WHERE ts>=?", [since]
    if kind:
        sql += " AND kind=?"; args.append(kind)
    if q:
        sql += " AND (title LIKE ? OR detail LIKE ? OR key LIKE ?)"; args += [f"%{q}%"] * 3
    sql += " ORDER BY ts DESC, id DESC LIMIT ?"; args.append(limit)
    with store._lock, store._conn() as c:
        return [dict(r) for r in c.execute(sql, args).fetchall()]


def catalog(kind=None, q=None, limit=1000):
    sql, args = "SELECT * FROM finds WHERE 1=1", []
    if kind:
        sql += " AND kind=?"; args.append(kind)
    if q:
        sql += " AND (title LIKE ? OR detail LIKE ? OR key LIKE ?)"; args += [f"%{q}%"] * 3
    sql += " ORDER BY last_ts DESC LIMIT ?"; args.append(limit)
    with store._lock, store._conn() as c:
        return [dict(r) for r in c.execute(sql, args).fetchall()]


def counts(days=None):
    with store._lock, store._conn() as c:
        total = {r["kind"]: r["n"] for r in c.execute("SELECT kind, COUNT(*) AS n FROM finds GROUP BY kind")}
        since = time.time() - (days or 1) * 86400
        fresh = {r["kind"]: r["n"] for r in c.execute(
            "SELECT kind, COUNT(*) AS n FROM find_log WHERE ts>=? AND action IN ('new','opened','alert') GROUP BY kind",
            (since,))}
    return {k: {"label": v, "total": total.get(k, 0), "new": fresh.get(k, 0)} for k, v in KINDS.items()}

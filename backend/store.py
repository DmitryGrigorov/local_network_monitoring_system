"""SQLite persistence for Network Monitoring System.

Stores discovered Wi-Fi access points, per-reading signal history (for the
site-survey matrix), LAN hosts, the game state and an event log.
Everything lives in a single file: data/bjorn.db
"""

import json
import os
import sqlite3
import threading
import time

from . import journal

_DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "bjorn.db")
_lock = threading.Lock()


def _conn():
    os.makedirs(os.path.dirname(_DB_PATH), exist_ok=True)
    c = sqlite3.connect(_DB_PATH)
    c.row_factory = sqlite3.Row
    return c


def _restrict():
    """macOS/Linux: the database holds the owner's settings — readable by the owner only."""
    if os.name != "nt":
        try:
            os.chmod(_DB_PATH, 0o600)
        except OSError:
            pass


def init():
    with _lock, _conn() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS networks (
                bssid TEXT PRIMARY KEY,
                ssid TEXT,
                auth TEXT,
                band TEXT,
                channel INTEGER,
                first_seen REAL,
                last_seen REAL,
                best_signal INTEGER
            );
            CREATE TABLE IF NOT EXISTS readings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL,
                bssid TEXT,
                ssid TEXT,
                signal INTEGER,
                location TEXT
            );
            CREATE TABLE IF NOT EXISTS hosts (
                mac TEXT PRIMARY KEY,
                ip TEXT,
                hostname TEXT,
                first_seen REAL,
                last_seen REAL
            );
            CREATE TABLE IF NOT EXISTS state (
                key TEXT PRIMARY KEY,
                value TEXT
            );
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL,
                kind TEXT,
                text TEXT
            );
            CREATE TABLE IF NOT EXISTS netmeta (
                net_id TEXT PRIMARY KEY,
                label TEXT,
                ssid TEXT,
                secret TEXT,
                updated REAL
            );
            CREATE TABLE IF NOT EXISTS watch_checks (
                key TEXT PRIMARY KEY,
                grp TEXT,
                title TEXT,
                status TEXT,
                detail TEXT,
                since REAL,
                last_ts REAL,
                fails INTEGER DEFAULT 0,
                alerted INTEGER DEFAULT 0,
                value REAL
            );
            CREATE TABLE IF NOT EXISTS flows (
                day TEXT, ip TEXT, host TEXT, route TEXT, node TEXT,
                up INTEGER, down INTEGER, conns INTEGER, last REAL,
                PRIMARY KEY (day, ip, host, route, node)
            );
            CREATE TABLE IF NOT EXISTS contacts (
                ts INTEGER, ip TEXT, host TEXT, n INTEGER, up INTEGER, down INTEGER,
                PRIMARY KEY (ts, ip, host)
            );
            CREATE TABLE IF NOT EXISTS seen (
                ip TEXT, host TEXT, first REAL, last REAL,
                PRIMARY KEY (ip, host)
            );
            CREATE TABLE IF NOT EXISTS marks (
                host TEXT PRIMARY KEY, mark TEXT, note TEXT, ts REAL
            );
            CREATE TABLE IF NOT EXISTS discovery (
                ip TEXT, kind TEXT, what TEXT, n INTEGER, first REAL, last REAL,
                PRIMARY KEY (ip, kind, what)
            );
            CREATE TABLE IF NOT EXISTS counters (
                kind TEXT, ip TEXT, host TEXT, up INTEGER, down INTEGER, ts REAL,
                PRIMARY KEY (kind, ip, host)
            );
            CREATE TABLE IF NOT EXISTS usage (
                day TEXT, kind TEXT, ip TEXT, host TEXT, up INTEGER, down INTEGER,
                PRIMARY KEY (day, kind, ip, host)
            );
            CREATE TABLE IF NOT EXISTS watch_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL,
                key TEXT,
                grp TEXT,
                title TEXT,
                status TEXT,
                detail TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_watch_log_ts ON watch_log(ts);
            CREATE INDEX IF NOT EXISTS idx_readings_bssid ON readings(bssid);
            CREATE INDEX IF NOT EXISTS idx_readings_loc ON readings(location);
            """
        )
        # v1.1: owner's label + «своё», randomized-MAC flag, last open-port check (JSON list)
        have = {r["name"] for r in c.execute("PRAGMA table_info(hosts)")}
        for col, typ in (("name", "TEXT"), ("trusted", "INTEGER DEFAULT 0"),
                         ("random_mac", "INTEGER DEFAULT 0"), ("ports", "TEXT"), ("ports_ts", "REAL"),
                         # v1.2: which network the device was last seen on (router MAC or subnet)
                         ("net_id", "TEXT"),
                         # v1.3: per-device alert rule: '' (как у всех) | 'mute' | 'watch'
                         ("rule", "TEXT")):
            if col not in have:
                c.execute(f"ALTER TABLE hosts ADD COLUMN {col} {typ}")
    from . import history          # history tables live in the same file (and get backfilled once)
    history.init()
    _restrict()


# ---- generic key/value state ------------------------------------------------

def get_state(key, default=None):
    with _lock, _conn() as c:
        row = c.execute("SELECT value FROM state WHERE key=?", (key,)).fetchone()
    if row is None:
        return default
    try:
        return json.loads(row["value"])
    except (ValueError, TypeError):
        return row["value"]


def set_state(key, value):
    with _lock, _conn() as c:
        c.execute(
            "INSERT INTO state(key, value) VALUES(?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, json.dumps(value)),
        )


# ---- events -----------------------------------------------------------------

def data_dir():
    return os.path.dirname(_DB_PATH)


def add_event(kind, text):
    with _lock, _conn() as c:
        c.execute(
            "INSERT INTO events(ts, kind, text) VALUES(?,?,?)",
            (time.time(), kind, text),
        )
    journal.write(data_dir(), "СОБЫТИЕ", f"{kind:<6}", text)


def recent_events(limit=40):
    with _lock, _conn() as c:
        rows = c.execute(
            "SELECT ts, kind, text FROM events ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(r) for r in rows]


# ---- networks + readings ----------------------------------------------------

def upsert_network(ap, location):
    """Insert/update an access point and append a signal reading.

    Returns True if this BSSID was never seen before (a new discovery).
    """
    now = time.time()
    with _lock, _conn() as c:
        row = c.execute(
            "SELECT bssid, best_signal FROM networks WHERE bssid=?", (ap["bssid"],)
        ).fetchone()
        is_new = row is None
        best = ap["signal"]
        if row and row["best_signal"] is not None:
            best = max(best, row["best_signal"])
        c.execute(
            "INSERT INTO networks(bssid, ssid, auth, band, channel, first_seen, last_seen, best_signal) "
            "VALUES(?,?,?,?,?,?,?,?) "
            "ON CONFLICT(bssid) DO UPDATE SET "
            "ssid=excluded.ssid, auth=excluded.auth, band=excluded.band, "
            "channel=excluded.channel, last_seen=excluded.last_seen, best_signal=?",
            (
                ap["bssid"], ap.get("ssid"), ap.get("auth"), ap.get("band"),
                ap.get("channel"), now, now, ap["signal"], best,
            ),
        )
        c.execute(
            "INSERT INTO readings(ts, bssid, ssid, signal, location) VALUES(?,?,?,?,?)",
            (now, ap["bssid"], ap.get("ssid"), ap["signal"], location),
        )
    return is_new


def networks_with_history(points=30):
    """Current known networks + a short tail of recent signal readings."""
    with _lock, _conn() as c:
        nets = c.execute(
            "SELECT * FROM networks ORDER BY last_seen DESC"
        ).fetchall()
        out = []
        for n in nets:
            hist = c.execute(
                "SELECT signal FROM readings WHERE bssid=? ORDER BY id DESC LIMIT ?",
                (n["bssid"], points),
            ).fetchall()
            spark = [h["signal"] for h in reversed(hist)]
            last = c.execute(
                "SELECT signal, ts, location FROM readings WHERE bssid=? ORDER BY id DESC LIMIT 1",
                (n["bssid"],),
            ).fetchone()
            d = dict(n)
            d["spark"] = spark
            d["signal"] = last["signal"] if last else n["best_signal"]
            d["last_ts"] = last["ts"] if last else n["last_seen"]
            out.append(d)
    return out


def survey_matrix():
    """For each location marker, the best signal recorded per SSID.

    This is the point of the whole tool: see coverage of each network at
    each spot you walked to.
    """
    with _lock, _conn() as c:
        rows = c.execute(
            "SELECT location, ssid, MAX(signal) AS best, COUNT(*) AS samples "
            "FROM readings WHERE location IS NOT NULL AND location<>'' "
            "GROUP BY location, ssid"
        ).fetchall()
    locations, ssids, cells = [], [], {}
    for r in rows:
        loc, ssid = r["location"], (r["ssid"] or "(hidden)")
        if loc not in locations:
            locations.append(loc)
        if ssid not in ssids:
            ssids.append(ssid)
        cells[(loc, ssid)] = {"best": r["best"], "samples": r["samples"]}
    return {"locations": locations, "ssids": ssids, "cells":
            {f"{l}||{s}": v for (l, s), v in cells.items()}}


def count_networks():
    with _lock, _conn() as c:
        return c.execute("SELECT COUNT(*) AS n FROM networks").fetchone()["n"]


# ---- hosts ------------------------------------------------------------------

def upsert_host(mac, ip, hostname, random_mac=False, net_id=None):
    """Returns (is_new, trusted). A device seen on another network moves to the current one."""
    now = time.time()
    with _lock, _conn() as c:
        row = c.execute("SELECT mac, trusted FROM hosts WHERE mac=?", (mac,)).fetchone()
        is_new = row is None
        c.execute(
            "INSERT INTO hosts(mac, ip, hostname, first_seen, last_seen, random_mac, net_id) "
            "VALUES(?,?,?,?,?,?,?) "
            "ON CONFLICT(mac) DO UPDATE SET ip=excluded.ip, "
            "hostname=COALESCE(excluded.hostname, hosts.hostname), last_seen=excluded.last_seen, "
            "random_mac=excluded.random_mac, net_id=COALESCE(excluded.net_id, hosts.net_id)",
            (mac, ip, hostname, now, now, 1 if random_mac else 0, net_id),
        )
    return is_new, bool(row["trusted"]) if row else False


def drop_ip_keyed(ip, mac):
    """Older versions keyed a device by IP when its MAC was unknown (this PC). Once the MAC is known,
    fold that row into the MAC one (keep the owner's label) instead of showing the device twice."""
    with _lock, _conn() as c:
        old = c.execute("SELECT * FROM hosts WHERE mac=?", (ip,)).fetchone()
        if old is None or ip == mac:
            return
        c.execute("UPDATE hosts SET name=COALESCE(name, ?), trusted=MAX(trusted, ?), "
                  "first_seen=MIN(first_seen, ?) WHERE mac=?",
                  (old["name"], old["trusted"] or 0, old["first_seen"], mac))
        c.execute("DELETE FROM hosts WHERE mac=?", (ip,))


def set_host_meta(mac, name=None, trusted=None):
    """Owner's label / «своё» for a device. False if there is no such device."""
    with _lock, _conn() as c:
        if c.execute("SELECT 1 FROM hosts WHERE mac=?", (mac,)).fetchone() is None:
            return False
        if name is not None:
            c.execute("UPDATE hosts SET name=? WHERE mac=?", (name.strip()[:60] or None, mac))
        if trusted is not None:
            c.execute("UPDATE hosts SET trusted=? WHERE mac=?", (1 if trusted else 0, mac))
    return True


def set_host_rule(mac, rule):
    """Per-device alert rule: '' — как у всех, 'mute' — не слать в Telegram, 'watch' — сообщать о приходе/уходе."""
    if rule not in ("", "mute", "watch"):
        return False
    with _lock, _conn() as c:
        return c.execute("UPDATE hosts SET rule=? WHERE mac=?", (rule or None, mac)).rowcount > 0


def get_host(mac):
    with _lock, _conn() as c:
        r = c.execute("SELECT * FROM hosts WHERE mac=?", (mac,)).fetchone()
    return dict(r) if r else None


def set_host_ports(mac, ports):
    with _lock, _conn() as c:
        c.execute("UPDATE hosts SET ports=?, ports_ts=? WHERE mac=?",
                  (json.dumps(ports, ensure_ascii=False), time.time(), mac))


def all_hosts(net_id=None, other=False):
    """Devices of one network (net_id), of every other network (other=True), or all of them."""
    sql, args = "SELECT * FROM hosts", ()
    if net_id is not None:
        sql += " WHERE net_id IS NOT ?" if other else " WHERE net_id IS ?"
        args = (net_id,)
    with _lock, _conn() as c:
        rows = c.execute(sql + " ORDER BY last_seen DESC", args).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        try:
            d["ports"] = json.loads(d["ports"]) if d.get("ports") else None
        except (ValueError, TypeError):
            d["ports"] = None
        d["trusted"] = bool(d.get("trusted"))
        d["random_mac"] = bool(d.get("random_mac"))
        out.append(d)
    return out


def count_hosts(net_id=None, other=False):
    sql, args = "SELECT COUNT(*) AS n FROM hosts", ()
    if net_id is not None:
        sql += " WHERE net_id IS NOT ?" if other else " WHERE net_id IS ?"
        args = (net_id,)
    with _lock, _conn() as c:
        return c.execute(sql, args).fetchone()["n"]


def forget_hosts(keep_net_id=None, mac=None):
    """Delete one device (mac) or every device not on keep_net_id. Returns how many were removed."""
    with _lock, _conn() as c:
        if mac:
            return c.execute("DELETE FROM hosts WHERE mac=?", (mac,)).rowcount
        return c.execute("DELETE FROM hosts WHERE net_id IS NOT ?", (keep_net_id,)).rowcount


# ---- per-router (network) settings: label, own Wi-Fi name, Wi-Fi password ----

def get_netmeta(net_id=None):
    """One record (dict or None) or, without net_id, all of them. `secret` is the protected password blob."""
    with _lock, _conn() as c:
        if net_id is None:
            return [dict(r) for r in c.execute("SELECT * FROM netmeta ORDER BY updated DESC")]
        r = c.execute("SELECT * FROM netmeta WHERE net_id=?", (net_id,)).fetchone()
    return dict(r) if r else None


def set_netmeta(net_id, label=None, ssid=None, secret=None):
    """None leaves a field as it is; '' clears it."""
    with _lock, _conn() as c:
        c.execute("INSERT OR IGNORE INTO netmeta(net_id, updated) VALUES(?,?)", (net_id, time.time()))
        for col, val in (("label", label), ("ssid", ssid), ("secret", secret)):
            if val is not None:
                c.execute(f"UPDATE netmeta SET {col}=?, updated=? WHERE net_id=?",
                          (val.strip()[:200] if col != "secret" else val, time.time(), net_id))


def forget_netmeta(net_id):
    with _lock, _conn() as c:
        return c.execute("DELETE FROM netmeta WHERE net_id=?", (net_id,)).rowcount


def known_net_ids():
    with _lock, _conn() as c:
        return [r["net_id"] for r in c.execute(
            "SELECT net_id, COUNT(*) AS n FROM hosts WHERE net_id IS NOT NULL GROUP BY net_id")]


# ---- ночной дозор: состояние проверок и журнал переходов ----------------------

def watch_get(key):
    with _lock, _conn() as c:
        r = c.execute("SELECT * FROM watch_checks WHERE key=?", (key,)).fetchone()
    return dict(r) if r else None


def watch_put(key, grp, title, status, detail, since, fails, alerted, value=None):
    with _lock, _conn() as c:
        c.execute(
            "INSERT INTO watch_checks(key, grp, title, status, detail, since, last_ts, fails, alerted, value) "
            "VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(key) DO UPDATE SET grp=excluded.grp, title=excluded.title, "
            "status=excluded.status, detail=excluded.detail, since=excluded.since, last_ts=excluded.last_ts, "
            "fails=excluded.fails, alerted=excluded.alerted, value=excluded.value",
            (key, grp, title, status, detail, since, time.time(), fails, 1 if alerted else 0, value))


def watch_all():
    with _lock, _conn() as c:
        return [dict(r) for r in c.execute("SELECT * FROM watch_checks ORDER BY grp, title")]


def watch_drop(keys):
    with _lock, _conn() as c:
        c.executemany("DELETE FROM watch_checks WHERE key=?", [(k,) for k in keys])


def watch_log_add(key, grp, title, status, detail):
    with _lock, _conn() as c:
        c.execute("INSERT INTO watch_log(ts, key, grp, title, status, detail) VALUES(?,?,?,?,?,?)",
                  (time.time(), key, grp, title, status, detail))
        c.execute("DELETE FROM watch_log WHERE ts < ?", (time.time() - 30 * 86400,))
    journal.write(data_dir(), "ДОЗОР", f"{status:<6}", f"{title}: {detail}")


def watch_log_key(key, since):
    """Entries of one check, oldest first."""
    with _lock, _conn() as c:
        rows = c.execute("SELECT * FROM watch_log WHERE key=? AND ts>=? ORDER BY id", (key, since)).fetchall()
    return [dict(r) for r in rows]


def flows_add(day, rows, now):
    """rows: [((ip, host, route, node), [up, down, conns])] — added to the day's totals."""
    if not rows:
        return
    with _lock, _conn() as c:
        for (ip, host, route, node), (up, down, n) in rows:
            c.execute("INSERT INTO flows(day, ip, host, route, node, up, down, conns, last) VALUES(?,?,?,?,?,?,?,?,?)"
                      " ON CONFLICT(day, ip, host, route, node) DO UPDATE SET up=up+excluded.up,"
                      " down=down+excluded.down, conns=conns+excluded.conns, last=excluded.last",
                      (day, ip, host, route, node, up, down, n, now))
        c.execute("DELETE FROM flows WHERE day < ?", (time.strftime("%Y-%m-%d", time.localtime(now - 31 * 86400)),))


def counters_get(kind):
    with _lock, _conn() as c:
        rows = c.execute("SELECT ip, host, up, down, ts FROM counters WHERE kind=?", (kind,)).fetchall()
    return {(r["ip"], r["host"]): (r["up"], r["down"], r["ts"]) for r in rows}


def counters_put(kind, rows, ts):
    """rows: {(ip, host): (up, down)} — the router's running totals as last seen."""
    with _lock, _conn() as c:
        c.execute("DELETE FROM counters WHERE kind=?", (kind,))
        c.executemany("INSERT INTO counters(kind, ip, host, up, down, ts) VALUES(?,?,?,?,?,?)",
                      [(kind, ip, host, u, d, ts) for (ip, host), (u, d) in rows.items()])


def usage_add(day, kind, rows):
    """rows: {(ip, host): (up, down)} — growth to add to the day."""
    if not rows:
        return
    with _lock, _conn() as c:
        c.executemany("INSERT INTO usage(day, kind, ip, host, up, down) VALUES(?,?,?,?,?,?)"
                      " ON CONFLICT(day, kind, ip, host) DO UPDATE SET up=up+excluded.up, down=down+excluded.down",
                      [(day, kind, ip, host, u, d) for (ip, host), (u, d) in rows.items() if u or d])
        c.execute("DELETE FROM usage WHERE day < ?", (time.strftime("%Y-%m-%d", time.localtime(time.time() - 62 * 86400)),))


def usage_since(day, kind):
    with _lock, _conn() as c:
        rows = c.execute("SELECT ip, host, SUM(up) up, SUM(down) down FROM usage WHERE day>=? AND kind=? GROUP BY ip, host",
                         (day, kind)).fetchall()
    return [dict(r) for r in rows]


def usage_first_day():
    with _lock, _conn() as c:
        r = c.execute("SELECT MIN(ts) t FROM counters").fetchone()
    return r["t"] if r else None


def flows_since(day):
    with _lock, _conn() as c:
        rows = c.execute("SELECT ip, host, route, node, SUM(up) up, SUM(down) down, SUM(conns) conns, MAX(last) last"
                         " FROM flows WHERE day>=? GROUP BY ip, host, route, node", (day,)).fetchall()
    return [dict(r) for r in rows]


def watch_log_since(ts, limit=500):
    with _lock, _conn() as c:
        rows = c.execute("SELECT * FROM watch_log WHERE ts>=? ORDER BY id DESC LIMIT ?", (ts, limit)).fetchall()
    return [dict(r) for r in rows]


# ---- contacts: one row per minute, device and server — the raw material of the beacon analysis ----
# Everything here stays in data/bjorn.db on this computer.

def contacts_add(ts, rows, keep_days=8):
    """rows: {(ip, host): (new_connections, up, down)} seen in the minute `ts` (epoch seconds, rounded down)."""
    if not rows:
        return
    ts = int(ts) // 60 * 60
    with _lock, _conn() as c:
        c.executemany("INSERT INTO contacts(ts, ip, host, n, up, down) VALUES(?,?,?,?,?,?)"
                      " ON CONFLICT(ts, ip, host) DO UPDATE SET n=n+excluded.n, up=up+excluded.up, down=down+excluded.down",
                      [(ts, ip, host, n, u, d) for (ip, host), (n, u, d) in rows.items()])
        c.executemany("INSERT INTO seen(ip, host, first, last) VALUES(?,?,?,?)"
                      " ON CONFLICT(ip, host) DO UPDATE SET last=excluded.last",
                      [(ip, host, ts, ts) for (ip, host) in rows])
        c.execute("DELETE FROM contacts WHERE ts < ?", (ts - keep_days * 86400,))


def contacts_since(ts):
    with _lock, _conn() as c:
        rows = c.execute("SELECT ts, ip, host, n, up, down FROM contacts WHERE ts>=? ORDER BY ts", (ts,)).fetchall()
    return [dict(r) for r in rows]


def seen_all():
    """{(ip, host): (first, last)} — when a device first went to a server, kept without a time limit."""
    with _lock, _conn() as c:
        rows = c.execute("SELECT ip, host, first, last FROM seen").fetchall()
    return {(r["ip"], r["host"]): (r["first"], r["last"]) for r in rows}


def marks_all():
    """{host: {mark, note}} — the owner's own verdicts: 'ok' (своё) or 'watch' (под наблюдением)."""
    with _lock, _conn() as c:
        rows = c.execute("SELECT host, mark, note FROM marks").fetchall()
    return {r["host"]: {"mark": r["mark"], "note": r["note"]} for r in rows}


def mark_set(host, mark, note=None):
    with _lock, _conn() as c:
        if mark:
            c.execute("INSERT INTO marks(host, mark, note, ts) VALUES(?,?,?,?)"
                      " ON CONFLICT(host) DO UPDATE SET mark=excluded.mark, note=excluded.note, ts=excluded.ts",
                      (host, mark, note, time.time()))
        else:
            c.execute("DELETE FROM marks WHERE host=?", (host,))


def discovery_add(rows, now=None):
    """rows: {(ip, kind, what): n} — discovery traffic heard on the local network (mDNS, SSDP)."""
    if not rows:
        return
    now = now or time.time()
    with _lock, _conn() as c:
        c.executemany("INSERT INTO discovery(ip, kind, what, n, first, last) VALUES(?,?,?,?,?,?)"
                      " ON CONFLICT(ip, kind, what) DO UPDATE SET n=n+excluded.n, last=excluded.last",
                      [(ip, kind, what, n, now, now) for (ip, kind, what), n in rows.items()])
        c.execute("DELETE FROM discovery WHERE last < ?", (now - 30 * 86400,))


def discovery_all(since=0):
    with _lock, _conn() as c:
        rows = c.execute("SELECT ip, kind, what, n, first, last FROM discovery WHERE last>=? ORDER BY last DESC", (since,)).fetchall()
    return [dict(r) for r in rows]


def contacts_summary(since):
    """Per (device, server) totals for the period, computed by SQLite — not one row per minute.
    → ([{ip, host, contacts, minutes, up, down, night, first, last}], {looks, first, last})."""
    with _lock, _conn() as c:
        rows = c.execute(
            "SELECT ip, host, SUM(n) contacts, SUM(n > 0) minutes, SUM(up) up, SUM(down) down,"
            " SUM(CASE WHEN CAST(strftime('%H', ts, 'unixepoch', 'localtime') AS INTEGER) BETWEEN 1 AND 5 THEN n ELSE 0 END) night,"
            " MIN(ts) first, MAX(ts) last FROM contacts WHERE ts>=? GROUP BY ip, host", (since,)).fetchall()
        span = c.execute("SELECT COUNT(DISTINCT ts) looks, MIN(ts) first, MAX(ts) last FROM contacts WHERE ts>=?", (since,)).fetchone()
    return [dict(r) for r in rows], dict(span)


def contacts_times(since, min_minutes):
    """{(ip, host): [ts, …]} — minutes with a new contact, only for pairs that have enough of them for a rhythm."""
    with _lock, _conn() as c:
        rows = c.execute(
            "SELECT c.ip, c.host, c.ts FROM contacts c JOIN (SELECT ip, host FROM contacts WHERE ts>=? AND n>0"
            " GROUP BY ip, host HAVING COUNT(*)>=?) p ON p.ip=c.ip AND p.host=c.host WHERE c.ts>=? AND c.n>0 ORDER BY c.ts",
            (since, min_minutes, since)).fetchall()
    out = {}
    for r in rows:
        out.setdefault((r["ip"], r["host"]), []).append(r["ts"])
    return out


def contacts_upstream(since, min_up):
    """{(ip, host): [(ts, up), …]} — only the minutes with a noticeable upstream (for the stream check)."""
    with _lock, _conn() as c:
        rows = c.execute("SELECT ip, host, ts, up FROM contacts WHERE ts>=? AND up>=? ORDER BY ts", (since, min_up)).fetchall()
    out = {}
    for r in rows:
        out.setdefault((r["ip"], r["host"]), []).append((r["ts"], r["up"]))
    return out

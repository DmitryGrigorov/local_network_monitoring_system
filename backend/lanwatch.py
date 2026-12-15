"""Who is looking for other devices inside the home network.

Traffic between two devices at home never passes the router's routing, so no router report shows
it. What every device on the same segment CAN hear is discovery traffic: mDNS (224.0.0.251:5353)
and SSDP (239.255.255.250:1900). Smart speakers, TVs and phones use it to find each other — this
is exactly how a speaker «sees the network».

This module only listens (joins the two multicast groups) and counts, per sender:
  * «ищет» — it asked who is out there (SSDP M-SEARCH, mDNS question);
  * «объявляет себя» — it told everyone what it is (SSDP NOTIFY, mDNS answer).
It never answers and never sends a packet. Counts are kept in the local database only.
"""

import socket
import struct
import threading
import time

from . import store

GROUPS = (("mdns", "224.0.0.251", 5353), ("ssdp", "239.255.255.250", 1900))
_state = {"running": False, "errors": {}, "heard": 0, "since": None}
_buf, _lock = {}, threading.Lock()

# what a service name means, in plain words
SERVICES = {
    "_googlecast": "ищет Chromecast и телевизоры", "_airplay": "AirPlay (Apple)", "_raop": "AirPlay-звук (Apple)",
    "_spotify-connect": "Spotify Connect", "_homekit": "HomeKit (Apple)", "_hap": "HomeKit (Apple)",
    "_matter": "Matter — умный дом", "_matterc": "Matter — подключение нового устройства", "_meshcop": "Thread — сеть умного дома",
    "_ipp": "принтеры", "_printer": "принтеры", "_smb": "общие папки", "_companion-link": "устройства Apple рядом",
    "_amzn-wplay": "Amazon (Fire TV / Echo)", "_amzn-alexa": "Amazon Alexa", "_yandexio": "Яндекс Станция",
    "_androidtvremote2": "пульт Android TV", "_sleep-proxy": "Apple — спящие устройства", "_workstation": "компьютеры в сети",
    "mediarenderer": "ищет телевизоры и колонки (DLNA)", "mediaserver": "ищет медиасерверы (DLNA)",
    "internetgatewaydevice": "ищет роутер, чтобы открыть порт (UPnP)", "wanipconnection": "ищет роутер, чтобы открыть порт (UPnP)",
    "dial-multiscreen": "ищет телевизоры для трансляции (DIAL)", "ssdp:all": "ищет все устройства подряд",
    "rootdevice": "ищет все устройства (UPnP)", "basic:1": "ищет умные устройства (UPnP)",
}


_BY_LENGTH = sorted(SERVICES, key=len, reverse=True)        # «_matterc» before «_matter», «_ipps» before «_ipp»


def explain(what):
    """A service name in plain words. mDNS names are matched by their first label («_hap._tcp.local» → «_hap»),
    SSDP targets — by the longest known fragment."""
    w = (what or "").lower()
    if w.startswith("_"):
        return SERVICES.get(w.split(".", 1)[0])
    return next((SERVICES[key] for key in _BY_LENGTH if not key.startswith("_") and key in w), None)


def parse_ssdp(data):
    """→ (kind, what) or None. kind: 'search' | 'announce'."""
    try:
        text = data.decode("utf-8", "replace")
    except Exception:
        return None
    head = text.split("\r\n", 1)[0].upper()
    fields = {}
    for line in text.split("\r\n")[1:]:
        k, sep, v = line.partition(":")
        if sep:
            fields[k.strip().upper()] = v.strip()
    if head.startswith("M-SEARCH"):
        return "search", fields.get("ST", "?")[:120]
    if head.startswith("NOTIFY"):
        return "announce", fields.get("NT", "?")[:120]
    return None


def _name(data, pos, depth=0):
    """DNS name at `pos` (with compression pointers) → (name, next position)."""
    labels, jumped, end = [], False, pos
    while pos < len(data) and depth < 8:
        ln = data[pos]
        if ln == 0:
            pos += 1
            break
        if ln & 0xC0 == 0xC0:
            if pos + 1 >= len(data):
                break
            ptr = ((ln & 0x3F) << 8) | data[pos + 1]
            if not jumped:
                end = pos + 2
            sub, _ = _name(data, ptr, depth + 1)
            labels.append(sub)
            jumped = True
            break
        labels.append(data[pos + 1:pos + 1 + ln].decode("utf-8", "replace"))
        pos += 1 + ln
    return ".".join(x for x in labels if x), (end if jumped else pos)


def parse_mdns(data):
    """→ [(kind, what)]: questions are 'search', answers are 'announce'. Only names, no record data."""
    if len(data) < 12:
        return []
    flags, qd, an = struct.unpack("!HHH", data[2:8])
    out, pos = [], 12
    try:
        for _ in range(min(qd, 20)):
            name, pos = _name(data, pos)
            pos += 4
            if name:
                out.append(("search", name[:120]))
        for _ in range(min(an, 20)):
            name, pos = _name(data, pos)
            if pos + 10 > len(data):
                break
            rdlen = struct.unpack("!H", data[pos + 8:pos + 10])[0]
            pos += 10 + rdlen
            if name:
                out.append(("announce", name[:120]))
    except (IndexError, struct.error):
        pass
    if flags & 0x8000:                                   # a response: its «questions» are not searches
        out = [("announce", w) for _k, w in out]
    return list(dict.fromkeys(out))


def record(ip, proto, kind, what):
    with _lock:
        k = (ip, f"{proto}:{kind}", what)
        _buf[k] = _buf.get(k, 0) + 1
        _state["heard"] += 1


def flush():
    with _lock:
        rows = dict(_buf)
        _buf.clear()
    store.discovery_add(rows)


def _listen(proto, group, port):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except OSError:
                pass
        s.bind(("", port))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(group) + socket.inet_aton("0.0.0.0"))
        s.settimeout(5)
    except OSError as e:
        _state["errors"][proto] = str(e)
        return
    _state["errors"].pop(proto, None)
    last = time.time()
    while _state["running"]:
        try:
            data, (ip, _p) = s.recvfrom(9000)
        except socket.timeout:
            data = None
        except OSError:
            break
        if data:
            if proto == "ssdp":
                hit = parse_ssdp(data)
                if hit:
                    record(ip, proto, *hit)
            else:
                for kind, what in parse_mdns(data):
                    record(ip, proto, kind, what)
        if time.time() - last > 30:
            flush()
            last = time.time()
    s.close()


def start():
    if _state["running"]:
        return
    _state.update(running=True, since=time.time())
    for proto, group, port in GROUPS:
        threading.Thread(target=_listen, args=(proto, group, port), daemon=True, name=f"lanwatch-{proto}").start()


def stop():
    _state["running"] = False


def report(names=None, days=7, own_ip=None):
    """→ {ok, listening, errors, devices:[{ip, name, searches:[…], announces:[…], seeker}]}.
    A «seeker» actively asks who is on the network — phones and PCs do it for casting and printing;
    for a speaker or a TV it means the device is mapping the home network."""
    flush()
    names = names or {}
    devs = {}
    for r in store.discovery_all(time.time() - days * 86400):
        proto, _, kind = r["kind"].partition(":")
        d = devs.setdefault(r["ip"], {"ip": r["ip"], "name": names.get(r["ip"]), "searches": {}, "announces": {},
                                      "last": 0, "self": r["ip"] == own_ip})
        bucket = d["searches"] if kind == "search" else d["announces"]
        label = explain(r["what"]) or r["what"]
        b = bucket.setdefault(label, {"what": label, "n": 0, "proto": proto, "known": bool(explain(r["what"]))})
        b["n"] += r["n"]
        d["last"] = max(d["last"], r["last"])
    out = []
    for d in devs.values():
        d["searches"] = sorted(d["searches"].values(), key=lambda x: -x["n"])[:12]
        d["announces"] = sorted(d["announces"].values(), key=lambda x: -x["n"])[:12]
        d["seeker"] = bool(d["searches"])
        d["wide"] = any("все устройства" in x["what"] or "открыть порт" in x["what"] for x in d["searches"])
        out.append(d)
    out.sort(key=lambda d: (not d["wide"], not d["seeker"], -d["last"]))
    return {"ok": True, "listening": _state["running"] and len(_state["errors"]) < len(GROUPS),
            "errors": dict(_state["errors"]), "heard": _state["heard"], "since": _state["since"], "devices": out}

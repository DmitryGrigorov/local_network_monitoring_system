"""Which program on THIS computer talks to which server — the one place where a connection can be
tied to a program name, because the router only sees the computer as a whole.

Reads local state only: the list of open TCP connections with their owning process and the system's
DNS cache (to turn an address back into the name the program asked for). Nothing is sent anywhere.
Windows: PowerShell (Get-NetTCPConnection, Get-Process, Get-DnsClientCache). macOS / Linux: lsof.
"""

import ipaddress
import json
import platform
import subprocess
import time

from . import classify, trackers

_IS_WIN = platform.system().lower().startswith("win")
_cache = {"ts": 0, "rep": None}
# The router's proxy answers DNS with stand-in addresses from this range (FakeIP). Python calls the range
# private, but a connection to it leaves the house through the proxy — exactly the ones worth seeing.
_FAKEIP = ipaddress.ip_network("198.18.0.0/15")

_PS = (
    "$ErrorActionPreference='SilentlyContinue';"
    "$p=@{};Get-Process|ForEach-Object{$p[[string]$_.Id]=@($_.ProcessName,$_.Path)};"
    "$c=Get-NetTCPConnection -State Established|Select-Object RemoteAddress,RemotePort,OwningProcess;"
    "$d=Get-DnsClientCache|Where-Object{$_.Data}|Select-Object Entry,Data;"
    "@{procs=$p;conns=@($c);dns=@($d)}|ConvertTo-Json -Depth 4 -Compress"
)


def _public(addr):
    try:
        ip = ipaddress.ip_address(addr.split("%")[0])
    except ValueError:
        return False
    if ip.version == 4 and ip in _FAKEIP:
        return True
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified)


def _fake(addr):
    try:
        return ipaddress.ip_address(addr) in _FAKEIP
    except ValueError:
        return False


def parse_windows(text):
    """PowerShell JSON → [{pid, process, path, remote, port, host}] for connections that leave the home network."""
    try:
        data = json.loads(text)
    except ValueError:
        return []
    procs = data.get("procs") or {}
    names = {}
    for e in data.get("dns") or []:
        if isinstance(e, dict) and e.get("Data") and e.get("Entry"):
            names.setdefault(str(e["Data"]), str(e["Entry"]).lower())
    conns = data.get("conns") or []
    if isinstance(conns, dict):
        conns = [conns]
    out = []
    for c in conns:
        addr = str(c.get("RemoteAddress") or "")
        if not _public(addr):
            continue
        pid = str(c.get("OwningProcess") or "")
        info = procs.get(pid) or [None, None]
        out.append({"pid": pid, "process": info[0] or f"pid {pid}", "path": info[1],
                    "remote": addr, "port": int(c.get("RemotePort") or 0), "host": names.get(addr)})
    return out


def parse_lsof(text):
    """`lsof -nP -iTCP -sTCP:ESTABLISHED` → the same rows (no DNS names: lsof shows addresses only)."""
    out = []
    for line in text.splitlines()[1:]:
        p = line.split()
        if len(p) < 9 or "->" not in p[8]:
            continue
        remote = p[8].split("->", 1)[1]
        addr, _, port = remote.rpartition(":")
        addr = addr.strip("[]")
        if _public(addr) and port.isdigit():
            out.append({"pid": p[1], "process": p[0], "path": None, "remote": addr, "port": int(port), "host": None})
    return out


def collect():
    try:
        if _IS_WIN:
            raw = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", _PS], capture_output=True,
                                 timeout=40, stdin=subprocess.DEVNULL).stdout.decode("utf-8", "replace")
            return parse_windows(raw), None
        raw = subprocess.run(["lsof", "-nP", "-iTCP", "-sTCP:ESTABLISHED"], capture_output=True, timeout=30,
                             stdin=subprocess.DEVNULL).stdout.decode("utf-8", "replace")
        return parse_lsof(raw), None
    except Exception as e:                       # no PowerShell / lsof, or it timed out
        return [], f"не удалось прочитать соединения этого компьютера: {e}"


def summarise(rows):
    """One line per (program, server): connections, ports, who it is and what it usually receives."""
    by = {}
    for r in rows:
        k = (r["process"], r["host"] or r["remote"])
        g = by.setdefault(k, {"process": r["process"], "path": r["path"], "host": r["host"], "remote": r["remote"],
                              "ports": set(), "n": 0})
        g["n"] += 1
        g["ports"].add(r["port"])
    out = []
    for g in by.values():
        kb = trackers.lookup(g["host"]) if g["host"] else None
        gs = classify.guess(g["host"] or g["remote"])
        odd = sorted(p for p in g["ports"] if p not in (80, 443, 5228, 993, 465, 587, 853))
        out.append({"process": g["process"], "path": g["path"], "host": g["host"], "remote": g["remote"],
                    "ports": sorted(g["ports"]), "n": g["n"], "company": kb["company"] if kb else None,
                    "title": gs["title"], "data": gs["data"], "risk": kb["risk"] if kb else (2 if not g["host"] else 1),
                    "named": bool(g["host"]), "odd_ports": odd, "via_proxy": _fake(g["remote"])})
    out.sort(key=lambda x: (-x["risk"], x["process"].lower(), x["host"] or x["remote"]))
    return out


def report(max_age=20):
    if _cache["rep"] and time.time() - _cache["ts"] < max_age:
        return _cache["rep"]
    rows, err = collect()
    items = summarise(rows)
    rep = {"ok": err is None, "error": err, "ts": time.time(), "items": items,
           "programs": len({i["process"] for i in items}), "connections": len(rows)}
    _cache.update(ts=time.time(), rep=rep)
    return rep

"""LAN host discovery for your own network.

Finds devices on the subnet this PC is attached to: a quick ping sweep of the
local /24 followed by a read of the system ARP table to map IP -> MAC. This is
ordinary inventory of a network you control (the same thing your router's
"attached devices" page shows). Only private (RFC1918) subnets; the open-port
check of your own devices lives in ports.py and uses in_own_network() as a guard.
"""

import ipaddress
import re
import socket
import subprocess
import platform
from concurrent.futures import ThreadPoolExecutor

# macOS `arp -a` drops leading zeros ("a4:b:5c:1:d2:3"), so octets may be one hex digit
_MAC_RE = re.compile(r"(?<![0-9A-Fa-f:])([0-9A-Fa-f]{1,2}(?:[:-][0-9A-Fa-f]{1,2}){5})(?![0-9A-Fa-f:])")
_IP_RE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})")
_IS_WIN = platform.system().lower().startswith("win")
_IS_MAC = platform.system() == "Darwin"


def norm_mac(raw):
    """«A4-0B-5C-01-D2-03» / «a4:b:5c:1:d2:3» → «a4:0b:5c:01:d2:03»."""
    return ":".join(p.zfill(2) for p in re.split(r"[:-]", raw)).lower()


def _local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except Exception:
        return None
    finally:
        s.close()


def _ping(ip):
    if _IS_WIN:
        cmd = ["ping", "-n", "1", "-w", "500", ip]
    elif _IS_MAC:
        cmd = ["ping", "-c", "1", "-t", "1", ip]      # macOS: -t = timeout in seconds, -W = ms
    else:
        cmd = ["ping", "-c", "1", "-W", "1", ip]
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=3)
        return ip if r.returncode == 0 else None
    except Exception:
        return None


def _arp_table():
    """Return {ip: mac} from the OS ARP cache."""
    table = {}
    try:
        out = subprocess.run(["arp", "-a"], capture_output=True, text=True,
                             timeout=10, errors="replace").stdout
    except Exception:
        return table
    for line in out.splitlines():
        ipm = _IP_RE.search(line)
        macm = _MAC_RE.search(line)
        if ipm and macm:
            mac = norm_mac(macm.group(1))
            if mac not in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
                table[ipm.group(1)] = mac
    return table


def _own_mac(ip):
    """MAC of this PC's adapter that holds `ip` (the ARP cache never lists ourselves)."""
    try:
        if _IS_WIN:
            ipconf = subprocess.run(["ipconfig", "/all"], capture_output=True,
                                    timeout=10).stdout.decode("cp866", errors="replace")
            # ipconfig /all: the adapter block that contains our IP also has its physical address
            for block in re.split(r"\r?\n(?=\S)", ipconf):
                if ip in block:
                    m = _MAC_RE.search(block)
                    if m:
                        return norm_mac(m.group(1))
            return None
        if _IS_MAC:
            out = subprocess.run(["ifconfig"], capture_output=True, timeout=10).stdout.decode("utf-8", "replace")
            for block in re.split(r"\n(?=\S)", out):
                if f"inet {ip} " in block:
                    m = re.search(r"\bether\s+([0-9a-f:]{11,17})", block)
                    if m:
                        return norm_mac(m.group(1))
            return None
        import uuid
        n = uuid.getnode()
        return ":".join(f"{(n >> s) & 0xff:02x}" for s in range(40, -1, -8))
    except Exception:
        return None


def _hostname(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None


def own_network():
    """The /24 this PC sits on, or None. Everything active (ping, port check) is limited to it."""
    ip = _local_ip()
    if not ip:
        return None
    net = ipaddress.ip_network(ip + "/24", strict=False)
    return net if net.is_private else None


def parse_gateway(text):
    """Default-gateway IP from `route -n get default` (macOS), `ip route show default` (Linux)
    or `route print -4 0.0.0.0` (Windows)."""
    for line in text.splitlines():
        s = line.strip()
        m = re.match(r"gateway:\s*(\d{1,3}(?:\.\d{1,3}){3})", s)          # macOS
        if m:
            return m.group(1)
        m = re.match(r"default via (\d{1,3}(?:\.\d{1,3}){3})", s)         # Linux
        if m:
            return m.group(1)
        parts = s.split()                                                 # Windows: 0.0.0.0 0.0.0.0 gw iface metric
        if len(parts) >= 3 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0" and _IP_RE.fullmatch(parts[2]):
            return parts[2]
    return None


def _gateway_ip():
    if _IS_WIN:
        cmd = ["route", "print", "-4", "0.0.0.0"]
    elif _IS_MAC:
        cmd = ["route", "-n", "get", "default"]
    else:
        cmd = ["ip", "route", "show", "default"]
    try:
        out = subprocess.run(cmd, capture_output=True, timeout=5).stdout.decode("utf-8", "replace")
    except Exception:
        return None
    return parse_gateway(out)


_net_cache = {"ts": 0.0, "ip": None, "value": None}


def current_network(max_age=15.0):
    """Identity of the network this PC is on now: {id, cidr, gateway, gateway_mac}, or None.
    The id is the router's MAC (two homes often share 192.168.1.0/24, routers never share a MAC);
    without it — the subnet. Cached for a few seconds: the UI asks for it on every refresh."""
    import time
    ip = _local_ip()
    now = time.time()
    c = _net_cache
    if c["ip"] == ip and now - c["ts"] < max_age and c["value"] is not None:
        return c["value"]
    net = own_network()
    if not net:
        c.update(ts=now, ip=ip, value=None)
        return None
    gw = _gateway_ip()
    gw_mac = None
    if gw:
        gw_mac = _arp_table().get(gw)
        if not gw_mac:
            _ping(gw)
            gw_mac = _arp_table().get(gw)
    value = {"id": f"gw:{gw_mac}" if gw_mac else f"net:{net}", "cidr": str(net),
             "gateway": gw, "gateway_mac": gw_mac}
    c.update(ts=now, ip=ip, value=value)
    return value


def in_own_network(ip):
    net = own_network()
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return bool(net) and a in net and a not in (net.network_address, net.broadcast_address)


def random_mac(mac):
    """Locally administered bit set → MAC randomized by the device (phones, tablets: «private Wi-Fi
    address»). Such a device gets a new MAC per network or over time and looks «new» again."""
    try:
        return bool(int(mac.split(":")[0], 16) & 0x02)
    except (ValueError, AttributeError, IndexError):
        return False


def _usable(ip, net):
    """Real host of our subnet — not multicast/broadcast junk that the ARP cache also lists."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return (a in net and a not in (net.network_address, net.broadcast_address)
            and not a.is_multicast and not a.is_unspecified)


def scan(max_workers=64):
    """Return (hosts, note). hosts: list of {ip, mac, hostname, random_mac}."""
    ip = _local_ip()
    if not ip:
        return [], "Could not determine local IP (not connected to a network?)"
    net = ipaddress.ip_network(ip + "/24", strict=False)
    if not net.is_private:
        return [], f"{net} — не домашняя (частная) сеть, сканировать не буду"
    targets = [str(h) for h in net.hosts()]

    socket.setdefaulttimeout(1.0)
    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        alive = [r for r in ex.map(_ping, targets) if r]

    arp = _arp_table()
    # include the PC itself
    if ip not in alive:
        alive.append(ip)

    hosts = []
    with ThreadPoolExecutor(max_workers=32) as ex:
        names = dict(zip(alive, ex.map(_hostname, alive)))
    for a in sorted(set(alive), key=lambda x: tuple(int(p) for p in x.split("."))):
        if not _usable(a, net):
            continue
        mac = arp.get(a) or (_own_mac(a) if a == ip else None)
        hn = names.get(a)
        if hn and hn.endswith((".lan", ".local", ".home")):
            hn = hn.rsplit(".", 1)[0]
        hosts.append({"ip": a, "mac": mac, "hostname": hn, "random_mac": random_mac(mac)})
    socket.setdefaulttimeout(None)
    return hosts, (None if hosts else "No hosts answered")

"""Protection checks that need nothing but this PC: the computer itself and the owner's Wi-Fi.

Every check returns {key, title, status, detail, fix?} with status ok | warn | bad | unknown.
All of it is reading local state — firewall profile, listening sockets, what the air shows.
"""

import platform
import re
import subprocess
import time

from . import lan, ports, store, wifi, channels

_IS_WIN = platform.system().lower().startswith("win")
_IS_MAC = platform.system() == "Darwin"


def _item(key, title, status, detail, fix=None):
    return {"key": key, "title": title, "status": status, "detail": detail, "fix": fix}


def _out(cmd, timeout=15):
    try:
        raw = subprocess.run(cmd, capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL).stdout
    except Exception:
        return ""
    return wifi._decode(raw or b"")


# ---- this PC -----------------------------------------------------------------

def parse_firewall(text):
    """`netsh advfirewall show allprofiles state` → {profile: True/False}. Locale-tolerant:
    a profile block is «… Profile Settings:» / «Параметры профиля …:», the state line holds ON/OFF/ВКЛ/ВЫКЛ."""
    out, cur = {}, None
    for line in text.splitlines():
        s = line.strip()
        if s.endswith(":") and not s.startswith("-"):
            cur = s.rstrip(":").strip()
            continue
        if cur and cur not in out:
            low = s.lower()
            if re.search(r"\b(off|выкл\w*|отключ\w*)\s*$", low):
                out[cur] = False
            elif re.search(r"\b(on|вкл\w*)\s*$", low):
                out[cur] = True
    return out


def parse_listening(text):
    """Ports this machine listens on beyond loopback, from `netstat -an` (Windows / macOS / Linux)."""
    found = set()
    for line in text.splitlines():
        s = line.split()
        if len(s) < 4 or not s[0].lower().startswith("tcp"):
            continue
        if s[-1].upper() not in ("LISTENING", "LISTEN"):
            continue
        local = s[1] if _looks_addr(s[1]) else s[3]
        m = re.match(r"^(.*)[:.](\d+)$", local)
        if not m:
            continue
        addr = m.group(1).strip("[]")
        if addr.startswith("127.") or addr in ("::1", "localhost"):
            continue
        found.add(int(m.group(2)))
    return found


def _looks_addr(tok):
    return bool(re.search(r"[:.]\d+$", tok)) and not tok.isdigit()


def pc_checks():
    items = []
    # 1. firewall
    if _IS_WIN:
        prof = parse_firewall(_out(["netsh", "advfirewall", "show", "allprofiles", "state"]))
        off = [p for p, on in prof.items() if not on]
        if not prof:
            items.append(_item("pc.firewall", "Брандмауэр Windows", "unknown", "не удалось прочитать состояние"))
        elif off:
            items.append(_item("pc.firewall", "Брандмауэр Windows", "bad", "выключен: " + ", ".join(off),
                               "Параметры → Конфиденциальность и защита → Безопасность Windows → Брандмауэр: включить все профили"))
        else:
            items.append(_item("pc.firewall", "Брандмауэр Windows", "ok", f"включён во всех профилях ({len(prof)})"))
    elif _IS_MAC:
        t = _out(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"]).lower()
        if "enabled" in t:
            items.append(_item("pc.firewall", "Брандмауэр macOS", "ok", "включён"))
        elif "disabled" in t:
            items.append(_item("pc.firewall", "Брандмауэр macOS", "warn", "выключен",
                               "Системные настройки → Сеть → Брандмауэр: включить"))
        else:
            items.append(_item("pc.firewall", "Брандмауэр macOS", "unknown", "не удалось прочитать состояние"))

    # 2. services of this PC reachable from the network
    listening = parse_listening(_out(["netstat", "-an"]))
    risky = [(p, ports.PORTS[p]) for p in sorted(listening) if p in ports.PORTS and ports.PORTS[p][1] == "high"]
    medium = [(p, ports.PORTS[p]) for p in sorted(listening) if p in ports.PORTS and ports.PORTS[p][1] == "medium"]
    if risky:
        items.append(_item("pc.services", "Службы этого ПК, открытые в сеть", "bad",
                           "; ".join(f"{p} {v[0]} — {v[2]}" for p, v in risky),
                           "Выключи службу, если не пользуешься ей, или закрой порт в брандмауэре"))
    elif medium:
        # SMB/NetBIOS listen on every Windows PC — worth knowing, not worth an alert every night
        items.append(_item("pc.services", "Службы этого ПК, открытые в сеть", "ok",
                           "опасных нет; обычные: " + "; ".join(f"{p} {v[0]} — {v[2]}" for p, v in medium)))
    elif listening:
        items.append(_item("pc.services", "Службы этого ПК, открытые в сеть", "ok",
                           f"опасных нет (слушает портов: {len(listening)})"))
    else:
        items.append(_item("pc.services", "Службы этого ПК, открытые в сеть", "unknown", "netstat ничего не показал"))

    # 3. antivirus (Windows Defender status, if PowerShell answers)
    if _IS_WIN:
        t = _out(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                  "$s=Get-MpComputerStatus; 'rt='+$s.RealTimeProtectionEnabled; 'age='+$s.AntivirusSignatureAge"], timeout=25)
        rt = re.search(r"rt=(\w+)", t)
        age = re.search(r"age=(\d+)", t)
        if rt:
            if rt.group(1).lower() != "true":
                items.append(_item("pc.av", "Антивирус (Defender)", "warn",
                                   "защита в реальном времени выключена (или работает другой антивирус)"))
            elif age and int(age.group(1)) > 7:
                items.append(_item("pc.av", "Антивирус (Defender)", "warn", f"базы не обновлялись {age.group(1)} дн."))
            else:
                items.append(_item("pc.av", "Антивирус (Defender)", "ok", "защита в реальном времени включена"))

    # 4. the network this PC is on
    net = lan.current_network()
    if net is None:
        items.append(_item("pc.net", "Сеть этого ПК", "unknown", "не подключён к домашней (частной) сети"))
    return items


# ---- own Wi-Fi ---------------------------------------------------------------

_WEAK = ("open", "открыт", "wep", "none", "нет")
_OLD = ("wpa-personal", "wpa-enterprise", "wpa personal", "tkip")
_COMMON = ("12345678", "123456789", "1234567890", "password", "qwertyui", "qwerty123", "11111111", "00000000",
           "87654321", "iloveyou", "admin123", "internet", "88888888", "password1", "1q2w3e4r", "qazwsxedc")


def auth_level(auth):
    """ok | old | weak | unknown for an advertised security string (EN/RU netsh, CoreWLAN, nmcli)."""
    a = (auth or "").lower().strip()
    if not a:
        return "unknown"
    if "wpa3" in a or "wpa2" in a or "sae" in a or "owe" in a:
        return "ok"
    if any(w in a for w in _WEAK):
        return "weak"
    if any(w in a for w in _OLD) or a == "wpa":
        return "old"
    return "unknown"


def password_issue(pw):
    """Why a Wi-Fi password is weak, or None. Judged locally; the password goes nowhere."""
    if not pw:
        return None
    if len(pw) < 8:
        return "короче 8 символов — WPA такой не примет"
    if pw.lower() in _COMMON:
        return "из списка самых частых — подбирается за секунды"
    if pw.isdigit() and len(pw) <= 10:
        return "только цифры — перебирается за часы (телефон, дата)"
    if len(set(pw)) <= 3:
        return "почти одинаковые символы"
    if len(pw) < 12:
        return "короче 12 символов — лучше длиннее"
    return None


def wifi_checks(own_ssids, password=None, networks=None, now=None):
    """Checks of the owner's Wi-Fi by what is heard in the air.
    own_ssids — names the owner listed for this router (settings)."""
    now = now or time.time()
    items = []
    nets = networks if networks is not None else store.networks_with_history(points=1)
    own = [s for s in (own_ssids or []) if s]
    if not own:
        return [_item("wifi.own", "Своя Wi‑Fi сеть", "unknown",
                      "не указано имя своей сети — впиши его в Настройки → Роутер и Wi‑Fi")]
    for ssid in own:
        aps = [n for n in nets if (n.get("ssid") or "") == ssid]
        k = f"wifi.{ssid}"
        if not aps:
            items.append(_item(k + ".seen", f"«{ssid}»", "unknown", "этой сети ещё не было в эфире"))
            continue
        live = [n for n in aps if now - (n.get("last_ts") or 0) < 90]
        levels = {auth_level(n.get("auth")) for n in aps}
        auths = sorted({n.get("auth") or "?" for n in aps})
        # 1. encryption
        if "weak" in levels:
            items.append(_item(k + ".enc", f"«{ssid}»: шифрование", "bad", "вещается без защиты или с WEP: " + ", ".join(auths),
                               "В роутере: Wi‑Fi → шифрование WPA2/WPA3"))
        elif "old" in levels:
            items.append(_item(k + ".enc", f"«{ssid}»: шифрование", "warn", "устаревшее: " + ", ".join(auths),
                               "В роутере: Wi‑Fi → шифрование WPA2/WPA3"))
        elif "ok" in levels:
            items.append(_item(k + ".enc", f"«{ssid}»: шифрование", "ok", ", ".join(auths)))
        else:
            items.append(_item(k + ".enc", f"«{ssid}»: шифрование", "unknown", "тип защиты не определился"))
        # 2. evil twin: the same name with different security, or a brand-new transmitter
        if len(levels - {"unknown"}) > 1:
            items.append(_item(k + ".twin", f"«{ssid}»: двойник", "bad",
                               "то же имя вещают точки с разной защитой: " + ", ".join(auths) + " — возможна подставная точка",
                               "Сверь адреса (BSSID) в «Эфире» со своим роутером; чужую не выбирай"))
        else:
            fresh = [n for n in aps if now - (n.get("first_seen") or now) < 86400 and len(aps) > 1]
            old = [n for n in aps if now - (n.get("first_seen") or now) >= 86400]
            if fresh and old:
                items.append(_item(k + ".twin", f"«{ssid}»: двойник", "warn",
                                   "новая точка с тем же именем за последние сутки: " + ", ".join(n["bssid"] for n in fresh),
                                   "Если роутер/повторитель не добавлялся — это чужая точка"))
            else:
                items.append(_item(k + ".twin", f"«{ssid}»: двойник", "ok", f"точек с этим именем: {len(aps)}, все знакомые"))
        # 3. in the air now
        items.append(_item(k + ".air", f"«{ssid}»: в эфире", "ok" if live else "warn",
                           f"слышно точек: {len(live)}, лучший сигнал {max((n.get('signal') or 0) for n in live)}%" if live
                           else "сейчас не слышно (роутер выключен или далеко)"))
        # 4. channel
        try:
            ch = channels.analyze(nets)
            for n in live:
                b = ch.get(n.get("band") or "")
                if b and b.get("best") and n.get("channel") and n["channel"] != b["best"]:
                    mine = next((c for c in b["channels"] if c["channel"] == n["channel"]), None)
                    best = next((c for c in b["channels"] if c["channel"] == b["best"]), None)
                    if mine and best and mine["load"] > 2 * max(best["load"], 0.5) and mine["aps"] + mine.get("overlap", 0) >= 4:
                        items.append(_item(k + f".ch{n['band']}", f"«{ssid}»: канал {n['band']}", "warn",
                                           f"канал {n['channel']} шумный, свободнее {b['best']}"))
        except Exception:
            pass
    issue = password_issue(password)
    if password:
        items.append(_item("wifi.password", "Пароль Wi‑Fi", "warn" if issue else "ok",
                           issue or f"{len(password)} символов, не из частых"))
    else:
        items.append(_item("wifi.password", "Пароль Wi‑Fi", "unknown",
                           "не сохранён — впиши в Настройки → Роутер и Wi‑Fi, и Bjorn оценит его стойкость"))
    return items

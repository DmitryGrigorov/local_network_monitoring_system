"""Open-port check of YOUR OWN devices (defensive).

For each device of this PC's own private /24 it tries a plain TCP connect to a short list of
well-known ports and reports which are open, with a plain-language note about the risk. That is
what a home-network audit needs: «the TV listens on ADB 5555», «the camera exposes RTSP».

Deliberately limited:
  * targets must be in lan.own_network() (private /24 of this PC) — anything else is refused;
  * TCP connect only: no banners grabbed, no logins tried, no payloads sent, connection closed at once;
  * ~30 ports, small concurrency, short timeout — a light check, not a sweep of all 65535.
"""

import socket
from concurrent.futures import ThreadPoolExecutor

from . import lan

# port: (service, level, note) — level: high | medium | info
PORTS = {
    21:    ("FTP", "high", "файлы и пароль передаются открытым текстом"),
    22:    ("SSH", "info", "удалённый вход в консоль; нормально для роутера/сервера, если только по ключу"),
    23:    ("Telnet", "high", "вход без шифрования — у камер и старых роутеров часто с паролем по умолчанию"),
    53:    ("DNS", "info", "сервер имён — нормально для роутера"),
    80:    ("HTTP", "info", "веб-страница/админка без шифрования"),
    139:   ("NetBIOS", "medium", "общие папки Windows (старый протокол)"),
    443:   ("HTTPS", "info", "веб-страница/админка"),
    445:   ("SMB", "medium", "общие папки Windows/NAS — проверь, что без гостевого доступа"),
    554:   ("RTSP", "medium", "видеопоток (камера, домофон) — часто без пароля"),
    1883:  ("MQTT", "medium", "умный дом; без пароля любой в сети может управлять устройствами"),
    1900:  ("UPnP", "medium", "устройство само открывает порты наружу через роутер"),
    3306:  ("MySQL", "high", "база данных открыта в сеть"),
    3389:  ("RDP", "high", "удалённый рабочий стол Windows — частая цель подбора пароля"),
    5000:  ("UPnP/NAS", "info", "веб-интерфейс NAS или UPnP"),
    5353:  ("mDNS", "info", "обнаружение устройств в сети"),
    5555:  ("ADB", "high", "отладка Android: без пароля даёт полное управление ТВ-приставкой/телефоном"),
    5900:  ("VNC", "high", "удалённый экран — часто со слабым паролем"),
    7681:  ("ttyd", "high", "терминал в браузере (root-консоль)"),
    8008:  ("Cast", "info", "Chromecast/Google Cast"),
    8009:  ("Cast", "info", "Chromecast/Google Cast"),
    8080:  ("HTTP-alt", "info", "веб-интерфейс/прокси"),
    8443:  ("HTTPS-alt", "info", "веб-интерфейс"),
    8888:  ("HTTP-alt", "info", "веб-интерфейс"),
    9000:  ("HTTP-alt", "info", "веб-интерфейс/служба"),
    9090:  ("API", "info", "API/панель (напр. Clash API прокси на роутере)"),
    9100:  ("Printer", "info", "сетевой принтер"),
    32400: ("Plex", "info", "медиасервер Plex"),
    49152: ("UPnP", "info", "служба UPnP устройства"),
    62078: ("iPhone", "info", "синхронизация iPhone/iPad по Wi-Fi"),
}
LEVEL_ORDER = {"high": 0, "medium": 1, "info": 2}


def _probe(ip, port, timeout):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        return port if s.connect_ex((ip, port)) == 0 else None
    except OSError:
        return None
    finally:
        s.close()


def check(ip, timeout=0.6, workers=16):
    """Open ports of one own device → list of {port, service, level, note}, riskiest first."""
    if not lan.in_own_network(ip):
        raise ValueError(f"{ip} — не адрес твоей домашней подсети, проверять не буду")
    with ThreadPoolExecutor(max_workers=workers) as ex:
        found = [p for p in ex.map(lambda p: _probe(ip, p, timeout), PORTS) if p]
    out = [{"port": p, "service": PORTS[p][0], "level": PORTS[p][1], "note": PORTS[p][2]} for p in found]
    return sorted(out, key=lambda x: (LEVEL_ORDER[x["level"]], x["port"]))


def check_many(ips, workers=4):
    """{ip: ports-list}; a few devices at a time so the home network is not hammered."""
    ips = [i for i in ips if lan.in_own_network(i)]
    with ThreadPoolExecutor(max_workers=workers) as ex:
        return dict(zip(ips, ex.map(check, ips)))

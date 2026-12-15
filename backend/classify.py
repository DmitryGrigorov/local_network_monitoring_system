"""A reasoned guess at WHAT a beacon sends — the content itself is encrypted (HTTPS), so Bjorn
never sees it. The guess rests on three things that are visible: the server name, the shape of
the traffic (bytes up vs down, how regular) and the kind of device. It is always shown as
«предположение» with its reasons and a confidence level, never as a fact.
"""

import re

from . import trackers

# (category id, title, words in the server name, what such services usually send)
CATEGORIES = [
    ("auth", "Вход и учётная запись",
     ("auth", "login", "id.", "oauth", "sso", "account", "passport", "token", "session", "signin"),
     ["идентификатор устройства", "токен входа / ID учётной записи", "версия приложения"]),
    ("telemetry", "Телеметрия и аналитика",
     ("analytic", "metric", "stat", "statistic", "telemetry", "track", "collect", "log.", "logs", "event", "report",
      "sentry", "crash", "appmetrica", "firebase", "amplitude", "mixpanel", "data-checker", "beacon"),
     ["события использования: что открывал, сколько времени", "модель устройства и версия ОС",
      "идентификатор установки", "ошибки и сбои"]),
    ("antifraud", "Антибот / антифрод",
     ("antibot", "antifraud", "captcha", "fingerprint", "risk", "guard", "shield"),
     ["отпечаток устройства (модель, экран, язык, часовой пояс)", "признаки эмулятора / автоматизации",
      "сетевой адрес"]),
    ("ads", "Реклама",
     ("ads", "adserver", "advert", "banner", "doubleclick", "adfox", "adriver", "mytarget", "promo"),
     ["рекламный идентификатор", "интересы и просмотренное", "примерное местоположение по IP"]),
    ("config", "Получение настроек",
     ("config", "settings", "remote-config", "featur", "experiment", "abtest", "flags"),
     ["версия приложения и устройства", "идентификатор для A/B-тестов"]),
    ("update", "Проверка обновлений",
     ("ota", "update", "upgrade", "firmware", "download", "dl."),
     ["модель устройства", "версия прошивки / ПО", "серийный номер или ID устройства"]),
    ("location", "Местоположение",
     ("geo", "geoip", "location", "locate", "ip-api", "ipinfo", "whereami", "maps"),
     ["внешний IP-адрес → город и провайдер", "иногда координаты устройства"]),
    ("push", "Push-уведомления",
     ("push", "pushserver", "mqtt", "notify", "notification", "mtalk", "xmpp", "fcm"),
     ["токен для push-уведомлений", "сигнал «я в сети»"]),
    ("media", "Медиа и ТВ-платформа",
     ("tv", "smarttv", "androidtv", "video", "iptv", "media", "stream", "epg", "vod", "music"),
     ["что смотрел и сколько", "модель ТВ / приставки", "идентификатор устройства"]),
    ("content", "Загрузка контента (CDN)",
     ("cdn", "static", "img", "image", "basket", "assets", "media.", "storage"),
     ["почти ничего о тебе: в основном скачивает картинки и файлы"]),
    ("connectivity", "Проверка интернета",
     ("captive", "connectivity", "generate_204", "ncsi", "msftconnect", "check", "ping"),
     ["только сам факт выхода в интернет"]),
    ("time", "Точное время", ("ntp", "time."), ["ничего личного — сверка часов"]),
]

_TV = re.compile(r"(tv|xiaomi-tv|android-tv|smart-tv|bravia|webos|tizen|mibox|chromecast)", re.I)
_ROUTER = re.compile(r"(keenetic|deco|router|mikrotik|tp-link|tplink|asus-rt|openwrt|mesh)", re.I)


def is_router_name(name):
    return bool(name and _ROUTER.search(name))


# Who is behind a server name, in plain words. Matched by a fragment of the name; said as «похоже на».
OWNERS = [
    ("vk-analytics.ru", "MyTracker — счётчик аналитики VK: встроен в приложения VK, Mail.ru, Одноклассников и во многие российские приложения и игры"),
    ("tracker-api", "счётчик аналитики, встроенный в приложение (SDK трекера)"),
    ("gitv.tv", "GITV — ТВ-платформа в телевизорах и приставках Xiaomi: вход и учёт просмотров"),
    ("appsflyer", "AppsFlyer — рекламная аналитика внутри приложений: откуда пришла установка, что делал в приложении"),
    ("adjust.com", "Adjust — рекламная аналитика внутри приложений"),
    ("appmetrica", "AppMetrica — аналитика Яндекса внутри приложений"),
    ("mc.yandex", "Яндекс.Метрика — счётчик посещений на сайтах"),
    ("google-analytics", "Google Analytics — счётчик посещений на сайтах и в приложениях"),
    ("app-measurement", "Firebase Analytics (Google) — аналитика внутри приложений Android/iOS"),
    ("crashlytics", "Firebase Crashlytics (Google) — отчёты о сбоях приложений"),
    ("doubleclick", "рекламная сеть Google"),
    ("graph.facebook", "Meta (Facebook) — SDK внутри приложений: события и реклама"),
    ("sentry.io", "Sentry — отчёты об ошибках приложений"),
    ("xiaomi", "службы Xiaomi на устройстве"), ("miui", "службы Xiaomi (MIUI) на устройстве"),
    ("samsung", "службы Samsung на устройстве"),
    ("keenetic", "облачные службы роутера Keenetic"), ("netcraze", "облачные службы роутера Keenetic (Netcraze)"),
    ("tplinkcloud", "облако TP-Link"),
]


def owner(domain):
    d = (domain or "").lower()
    kb = trackers.lookup(d)
    if kb:
        return ("" if kb["sure"] else "предположительно ") + f"{kb['company']} — {kb['title'].lower()}"
    return next((text for frag, text in OWNERS if frag in d), None)


_TOKEN = re.compile(r"[a-z]+")


def _hit(word, domain):
    """Does a category word occur in the server name as a WORD, not as a piece of another one?
    «id.» — a whole label; short words (tv, ads, ota…) — a whole token; longer ones may start a token
    («analytic» in «analytics»). «static» is not «stat», «storage-tv2» is not «tv» inside a word."""
    labels = domain.split(".")
    if word.endswith("."):
        return word[:-1] in labels[:-1]
    if "." in word or "-" in word or "_" in word:
        return word in domain
    tokens = [t for lab in labels[:-1] for t in _TOKEN.findall(lab)]      # the last label is the zone (.tv, .media)
    if len(word) < 5:                              # short words: the whole token, or its plural («stat» → «stats»)
        return word in tokens or word + "s" in tokens
    return any(t.startswith(word) for t in tokens)


# how much goes UP per contact → what kind of sending it is (bytes)
def shape(up, down, contacts):
    """→ (id, text) or None. Judged by the size of one contact, not by the total."""
    if not contacts or up is None:
        return None
    per = up / max(contacts, 1)
    if per < 2048 and (down or 0) / max(contacts, 1) < 8192:
        return "ping", f"за одно обращение уходит ~{human(per)} — это отметка «я в сети», в неё помещается только идентификатор"
    if per < 200_000:
        return "events", f"за одно обращение уходит ~{human(per)} — столько занимает пачка событий или статистики"
    if up > 2 * (down or 1):
        return "upload", f"за одно обращение уходит ~{human(per)} и это больше, чем приходит — похоже на выгрузку файлов, журналов или записи"
    return "exchange", f"за одно обращение уходит ~{human(per)} — обычный обмен данными"


def stream(up_per_min, minutes):
    """A steady upstream for many minutes in a row → (id, text) or None.
    Voice is 16–64 kbit/s ≈ 120–480 KB a minute; video starts near 400 kbit/s ≈ 3 MB a minute."""
    if minutes < 5 or not up_per_min:
        return None
    if up_per_min >= 3_000_000:
        return "video", f"{minutes} мин подряд уходило ~{human(up_per_min)} в минуту — так выглядит передача видео"
    if 100_000 <= up_per_min <= 700_000:
        return "audio", f"{minutes} мин подряд уходило ~{human(up_per_min)} в минуту — так выглядит передача звука (голос)"
    return None


def guess(domain, proto=None, up=None, down=None, period=None, device=None, paths=(), contacts=None):
    """→ {category, title, data:[…], confidence: 'низкая'|'средняя'|'высокая', why:[…], company, risk}.
    contacts — how many separate contacts the bytes belong to (then the size of ONE contact is judged)."""
    d = (domain or "").lower()
    why, cat = [], None
    kb = trackers.lookup(d)
    if kb:
        cat = (kb["kind"], kb["title"], list(kb["data"]))
        why.append(f"сервер известен: {kb['company']}" if kb["sure"]
                   else f"сервер предположительно {kb['company']} — владелец не проверен")
    else:
        for cid, title, words, data in CATEGORIES:
            hit = next((w for w in words if _hit(w, d)), None)
            if hit:
                cat = (cid, title, list(data))
                why.append(f"в имени сервера есть «{hit.strip('.')}»")
                break
    score = (2 if kb["sure"] else 1) if kb else (1 if cat else 0)
    sh = shape(up, down, contacts)
    if sh:
        why.append(sh[1])
        score += 1
        if sh[0] == "upload" and (not cat or cat[0] in ("content", "connectivity", "time", "cdn", "update")):
            cat = ("upload", "Выгрузка данных", ["что-то накопленное на устройстве: журналы, статистика, файлы, записи"])
    # traffic shape
    if up is not None and down is not None and (up or down):
        if sh and sh[0] == "upload":
            pass                                   # already said and counted by the size of one contact
        elif up > max(4096, 2 * (down or 1)):
            why.append(f"отправляет больше, чем получает (↑{human(up)} против ↓{human(down)}) — похоже на выгрузку данных")
            if not cat or cat[0] in ("content", "connectivity", "time"):
                cat = ("upload", "Выгрузка данных", ["что-то накопленное на устройстве: журналы, статистика, файлы"])
            score += 1
        elif down > 20 * max(up, 1) and down > 100_000:
            why.append(f"в основном скачивает (↓{human(down)}) — скорее загрузка контента")
        elif up + down < 20_000:
            why.append("обмен крошечный — это «отметка», а не передача файлов")
    if period and "раз в" in period:
        why.append(f"обращается регулярно ({period}) — так работают фоновые службы, а не человек")
        score += 1
    if device and _TV.search(device) and (not cat or cat[0] in ("auth", "media", "telemetry")):
        why.append(f"устройство — телевизор ({device}): ТВ-платформы обычно собирают статистику просмотров")
        if not cat:
            cat = ("media", "Медиа и ТВ-платформа", ["что смотрел и сколько", "модель ТВ", "идентификатор устройства"])
        elif "что смотрел и сколько" not in cat[2]:
            cat[2].append("что смотрел и сколько (типично для ТВ)")
    if proto and "HTTP" in proto.upper() and "SSL" not in proto.upper():
        why.append("соединение без шифрования — адреса запросов видны (см. ниже)")
        score += 1
    if paths:
        joined = " ".join(paths).lower()
        for cid, title, words, data in CATEGORIES:
            hit = next((w for w in words if w.strip(".") in joined), None)
            if hit:
                why.append(f"в адресе запроса есть «{hit.strip('.')}»")
                if not cat:
                    cat = (cid, title, list(data))
                score += 1
                break
    if not cat:
        cat = ("unknown", "Не опознано", ["идентификатор устройства и сетевой адрес — это видит любой сервер"])
        why.append("по имени и поведению не определить — нужен ручной разбор")
    conf = "высокая" if score >= 3 else ("средняя" if score == 2 else "низкая")
    return {"category": cat[0], "title": cat[1], "data": cat[2], "confidence": conf, "why": why,
            "company": kb["company"] if kb else None, "risk": kb["risk"] if kb else None}


def human(n):
    n = int(n or 0)
    for unit, size in (("МБ", 1 << 20), ("КБ", 1 << 10)):
        if n >= size:
            return f"{n / size:.1f} {unit}"
    return f"{n} Б"


# ---- device type -------------------------------------------------------------
# (type, icon, label, name patterns)
DEVICE_TYPES = [
    ("router", "📡", "роутер / mesh-узел", r"keenetic|deco|router|mikrotik|tp-?link|openwrt|routerich|asus-rt|mesh|zyxel|netis"),
    ("tv", "📺", "телевизор / ТВ-приставка", r"(^|[-_ ])tv|smart-?tv|bravia|webos|tizen|mibox|chromecast|android-?tv|firetv|apple-?tv"),
    ("phone", "📱", "телефон", r"phone|iphone|android|galaxy|redmi|poco|pixel|xiaomi-\d|honor|huawei|oneplus|realme|cmf"),
    ("tablet", "📲", "планшет", r"ipad|tab|tablet|kindle"),
    ("laptop", "💻", "ноутбук / Mac", r"macbook|^mac$|mac-|imac|laptop|notebook|thinkpad|ultrabook"),
    ("pc", "🖥", "компьютер", r"desktop|^pc|-pc$|pc$|workstation|win-|desktop-"),
    ("vacuum", "🤖", "робот-пылесос / умная техника", r"robot|vacuum|roborock|dreame|midea|ecovacs|roomba"),
    ("printer", "🖨", "принтер", r"printer|epson|canon|brother|hp[-_]|laserjet|kyocera"),
    ("camera", "📷", "камера", r"cam|ipc|hikvision|dahua|ezviz|imou|yi-"),
    ("speaker", "🔊", "умная колонка", r"alice|yandex-?station|station|echo|homepod|sonos|speaker|marusia"),
    ("console", "🎮", "игровая приставка", r"playstation|ps[45]|xbox|switch|nintendo"),
    ("watch", "⌚", "часы / браслет", r"watch|band|fitbit|amazfit|garmin"),
    ("iot", "💡", "умный дом", r"lamp|light|bulb|plug|socket|sensor|esp[-_]|tuya|sonoff|shelly|yeelight|kettle|purifier|humidifier"),
]
PORT_HINTS = {9100: ("printer", "порт 9100 — печать"), 631: ("printer", "порт 631 — печать (IPP)"),
              554: ("camera", "порт 554 — видеопоток RTSP"), 8009: ("tv", "порт 8009 — Chromecast"),
              62078: ("phone", "порт 62078 — служба iPhone/iPad"), 3389: ("pc", "порт 3389 — удалённый рабочий стол Windows"),
              445: ("pc", "порт 445 — общие папки Windows"), 548: ("laptop", "порт 548 — общие папки Mac"),
              5000: ("pc", "порт 5000 — NAS / AirPlay"), 7000: ("laptop", "порт 7000 — AirPlay"),
              1900: ("router", "порт 1900 — UPnP"), 53: ("router", "порт 53 — раздаёт DNS")}
DOMAIN_HINTS = [("nvidia", "pc", "ходит на серверы NVIDIA — компьютер с видеокартой"),
                ("gitv", "tv", "ТВ-платформа GITV — телевизоры Xiaomi"),
                ("xiaomi-tv", "tv", "серверы Xiaomi TV"), ("mitv", "tv", "серверы Xiaomi TV"),
                ("smarttv", "tv", "серверы Smart TV"), ("wildberries", "phone", "приложение Wildberries — обычно телефон"),
                ("apple.com", "phone", "серверы Apple"), ("icloud", "phone", "iCloud"),
                ("windowsupdate", "pc", "обновления Windows"), ("msftconnect", "pc", "проверка сети Windows"),
                ("roborock", "vacuum", "облако Roborock"), ("midea", "vacuum", "облако Midea"),
                ("yandex.net/station", "speaker", "Яндекс Станция"), ("keenetic", "router", "облако Keenetic")]


def device_guess(name=None, random_mac=False, ports=(), domains=(), router_side=False):
    """→ {type, icon, label, confidence, why:[…]} — a guess, with its reasons."""
    nm = (name or "").lower()
    votes, why = {}, []

    def vote(t, w, reason):
        votes[t] = votes.get(t, 0) + w
        why.append(reason)
    for t, icon, label, pat in DEVICE_TYPES:
        if nm and re.search(pat, nm):
            vote(t, 3, f"имя «{name}»")
            break
    for p in ports or ():
        port = p["port"] if isinstance(p, dict) else p
        if port in PORT_HINTS:
            t, reason = PORT_HINTS[port]
            vote(t, 2, reason)
    for d in domains or ():
        for key, t, reason in DOMAIN_HINTS:
            if key in d.lower():
                vote(t, 2, reason)
                break
    if random_mac:
        if not votes or max(votes, key=votes.get) in ("phone", "tablet", "laptop", "watch"):
            vote("phone", 1, "случайный MAC — так делают телефоны, планшеты и ноутбуки")
    if router_side:
        vote("router", 3, "за ним видны чужие подсети — это роутер в режиме маршрутизатора")
    if not votes:
        return {"type": "unknown", "icon": "❔", "label": "не определить", "confidence": "—",
                "why": ["нет имени, открытых портов и известных серверов"]}
    t = max(votes, key=votes.get)
    icon, label = next(((i, l) for tt, i, l, _ in DEVICE_TYPES if tt == t), ("❔", t))
    s = votes[t]
    conf = "высокая" if s >= 4 else ("средняя" if s >= 2 else "низкая")
    return {"type": t, "icon": icon, "label": label, "confidence": conf, "why": list(dict.fromkeys(why))}

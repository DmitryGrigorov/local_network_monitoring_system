"""Built-in knowledge base: whose server is this and what do such servers usually receive.

A fixed list that ships with the program — nothing is downloaded and nothing about the home network
leaves this computer. A server name is matched by its suffix on a label boundary, the longest
suffix wins: «stat.boosty.to» matches «boosty.to», never «to».

Every answer is a statement about the SERVICE, not about what was actually sent: the content is
encrypted. Callers show it as «предположение».
"""

import ipaddress

# category id -> (title, what such services usually receive, risk)
# risk: 0 harmless plumbing · 1 ordinary service of an app · 2 tracking / advertising · 3 should not be on a home device
KINDS = {
    "analytics": ("Аналитика внутри приложений",
                  ["идентификатор установки и устройства", "какие экраны открывал и сколько времени", "модель устройства, версия ОС, оператор"], 2),
    "ads": ("Реклама",
            ["рекламный идентификатор", "что смотрел и на что нажимал", "примерное местоположение по IP"], 2),
    "tv_measure": ("Измерение телесмотрения",
                   ["что и сколько смотрел", "идентификатор телевизора", "время включения канала или ролика"], 2),
    "vendor": ("Телеметрия производителя устройства",
               ["модель, серийный номер или ID устройства", "версия прошивки", "как устройством пользуются"], 2),
    "crash": ("Отчёты об ошибках", ["текст ошибки и где она случилась", "модель устройства и версия приложения"], 1),
    "antifraud": ("Антибот / антифрод",
                  ["отпечаток устройства (модель, экран, язык, часовой пояс)", "признаки эмулятора или автоматизации", "сетевой адрес"], 1),
    "push": ("Push-уведомления", ["токен для уведомлений", "сигнал «я в сети»"], 1),
    "voice": ("Голосовой помощник",
              ["запись голоса после слова активации", "что спросил и что ответили", "идентификатор колонки и учётной записи"], 2),
    "iot_cloud": ("Облако умного устройства",
                  ["состояние устройства и команды", "идентификатор устройства и учётной записи", "иногда карта помещения, звук или видео"], 1),
    "router_cloud": ("Облако роутера", ["идентификатор роутера", "внешний адрес и состояние", "удалённое управление, если включено"], 1),
    "app": ("Служба приложения", ["учётная запись", "то, что делаешь в приложении"], 1),
    "bank": ("Банковское приложение", ["учётная запись", "отпечаток устройства для защиты от мошенничества"], 1),
    "market": ("Биржевые котировки", ["список бумаг, которые запрашивает программа"], 1),
    "cloud_storage": ("Облачное хранилище", ["файлы, фото или резервные копии", "учётная запись"], 1),
    "game": ("Игровая платформа", ["учётная запись", "статус «в сети» и во что играешь"], 1),
    "vpn": ("VPN / прокси-расширение", ["весь трафик браузера идёт через этот сервер"], 2),
    "mdm": ("Удалённое управление устройством (MDM)",
            ["список программ и настроек", "серийный номер", "команды организации этому устройству"], 3),
    "proxyware": ("Продажа твоего интернет-канала",
                  ["чужой трафик идёт через твой адрес", "твой IP становится выходом для незнакомых людей"], 3),
    "torrent": ("Торрент-трекер", ["твой внешний адрес виден всем участникам раздачи"], 2),
    "dyndns": ("Динамический DNS",
               ["имя ведёт на чей-то домашний или временный сервер — так прячут управление камерами и вредоносными программами"], 3),
    "messenger": ("Мессенджер", ["сообщения и звонки (зашифрованы)", "учётная запись", "статус «в сети»"], 1),
    "hosting": ("Крупная сеть или хостинг", ["по адресу не понять, какой именно сайт: за этой сетью их тысячи"], 1),
    "update": ("Проверка обновлений", ["модель устройства", "версия прошивки или программы"], 0),
    "connectivity": ("Проверка интернета", ["только сам факт выхода в интернет"], 0),
    "time": ("Точное время", ["ничего личного — сверка часов"], 0),
    "cdn": ("Загрузка файлов и картинок (CDN)", ["почти ничего о тебе: скачивает статику"], 0),
    "cert": ("Проверка сертификатов", ["серийный номер проверяемого сертификата сайта"], 0),
}

# (suffix, company, kind)
_DB = [
    # --- analytics SDKs
    ("app-measurement.com", "Firebase Analytics (Google)", "analytics"),
    ("google-analytics.com", "Google Analytics", "analytics"),
    ("firebaselogging-pa.googleapis.com", "Firebase (Google)", "analytics"),
    ("appsflyer.com", "AppsFlyer", "analytics"), ("appsflyersdk.com", "AppsFlyer", "analytics"),
    ("adjust.com", "Adjust", "analytics"), ("adjust.io", "Adjust", "analytics"),
    ("branch.io", "Branch", "analytics"), ("amplitude.com", "Amplitude", "analytics"),
    ("mixpanel.com", "Mixpanel", "analytics"), ("segment.io", "Segment", "analytics"),
    ("flurry.com", "Flurry (Yahoo)", "analytics"), ("kochava.com", "Kochava", "analytics"),
    ("appmetrica.yandex.net", "AppMetrica (Яндекс)", "analytics"), ("appmetrica.yandex.ru", "AppMetrica (Яндекс)", "analytics"),
    ("mc.yandex.ru", "Яндекс.Метрика", "analytics"), ("mc.yandex.com", "Яндекс.Метрика", "analytics"),
    ("tracker-api.my.com", "MyTracker (VK)", "analytics"), ("vk-analytics.ru", "MyTracker (VK)", "analytics"),
    ("top-fwz1.mail.ru", "Рейтинг Mail.ru (VK)", "analytics"), ("tns-counter.ru", "Mediascope — счётчик аудитории", "tv_measure"),
    ("mediavitrina.ru", "Витрина ТВ — учёт просмотров", "tv_measure"), ("telecid.ru", "Telecid — учёт телесмотрения", "tv_measure"),
    ("scorecardresearch.com", "Comscore", "analytics"), ("hotjar.com", "Hotjar", "analytics"),
    ("clarity.ms", "Microsoft Clarity", "analytics"), ("newrelic.com", "New Relic", "analytics"),
    ("observability.x5.ru", "X5 (Пятёрочка) — телеметрия приложения", "analytics"),
    ("stat.boosty.to", "Boosty — статистика", "analytics"),
    # --- crash reports
    ("crashlytics.com", "Firebase Crashlytics (Google)", "crash"), ("sentry.io", "Sentry", "crash"),
    ("bugsnag.com", "Bugsnag", "crash"), ("instabug.com", "Instabug", "crash"),
    # --- ads
    ("doubleclick.net", "рекламная сеть Google", "ads"), ("googlesyndication.com", "рекламная сеть Google", "ads"),
    ("googleadservices.com", "рекламная сеть Google", "ads"), ("adservice.google.com", "рекламная сеть Google", "ads"),
    ("an.yandex.ru", "Рекламная сеть Яндекса", "ads"), ("adfox.ru", "AdFox (Яндекс)", "ads"),
    ("mytarget.my.com", "myTarget (VK)", "ads"), ("ad.mail.ru", "реклама VK", "ads"), ("adriver.ru", "AdRiver", "ads"),
    ("criteo.com", "Criteo", "ads"), ("unityads.unity3d.com", "Unity Ads", "ads"), ("applovin.com", "AppLovin", "ads"),
    ("ironsrc.mobi", "ironSource", "ads"), ("vungle.com", "Vungle", "ads"), ("taboola.com", "Taboola", "ads"),
    ("rtbcdn.ru", "рекламная биржа (RTB)", "ads"), ("adx.tv.mi.com", "реклама в телевизорах Xiaomi", "ads"),
    ("ad.xiaomi.com", "реклама Xiaomi", "ads"), ("amazon-adsystem.com", "реклама Amazon", "ads"),
    ("graph.facebook.com", "Meta (Facebook) SDK", "analytics"), ("facebook.net", "Meta (Facebook)", "ads"),
    # --- device makers
    ("tracking.miui.com", "Xiaomi — статистика использования", "vendor"), ("data.mistat.xiaomi.com", "Xiaomi — статистика", "vendor"),
    ("pandora.xiaomi.com", "Xiaomi TV — платформа и рекомендации", "vendor"), ("tv.global.mi.com", "Xiaomi TV — платформа", "vendor"),
    ("tv.mi.com", "Xiaomi TV — платформа", "vendor"), ("gitv.tv", "GITV — ТВ-платформа Xiaomi", "vendor"),
    ("xiaomi.com", "службы Xiaomi", "vendor"), ("miui.com", "службы Xiaomi (MIUI)", "vendor"), ("mi.com", "службы Xiaomi", "vendor"),
    ("samsungcloudsolution.com", "Samsung Smart TV", "vendor"), ("samsungacr.com", "Samsung — распознавание того, что на экране", "tv_measure"),
    ("samsung.com", "службы Samsung", "vendor"), ("lgtvsdp.com", "LG Smart TV", "vendor"), ("lgsmartad.com", "реклама LG Smart TV", "ads"),
    ("hicloud.com", "облако Huawei", "vendor"), ("dbankcloud.cn", "облако Huawei", "vendor"), ("dbankcloud.com", "облако Huawei", "vendor"),
    ("vortex.data.microsoft.com", "телеметрия Windows", "vendor"),
    ("events.data.microsoft.com", "телеметрия Windows", "vendor"), ("telemetry.mozilla.org", "телеметрия Firefox", "vendor"),
    # --- voice assistants
    ("alexa.amazon.com", "Amazon Alexa", "voice"), ("avs-alexa-na.amazon.com", "Amazon Alexa (голосовая служба)", "voice"),
    ("avs-alexa-eu.amazon.com", "Amazon Alexa (голосовая служба)", "voice"), ("device-metrics-us.amazon.com", "Amazon — метрики устройства", "vendor"),
    ("device-metrics-us-2.amazon.com", "Amazon — метрики устройства", "vendor"), ("quasar.yandex.net", "Яндекс Станция (Алиса)", "voice"),
    ("quasar.yandex.ru", "Яндекс Станция (Алиса)", "voice"), ("uniproxy.alice.yandex.net", "Алиса — голосовой канал", "voice"),
    ("alice.yandex.net", "Алиса (Яндекс)", "voice"), ("voiceservices.yandex.net", "Яндекс — распознавание речи", "voice"),
    ("marusia.mail.ru", "Маруся (VK)", "voice"),
    # --- IoT clouds
    ("tuyaeu.com", "Tuya — облако умного дома", "iot_cloud"), ("tuyacn.com", "Tuya — облако умного дома", "iot_cloud"),
    ("tuyaus.com", "Tuya — облако умного дома", "iot_cloud"), ("iot.mi.com", "Xiaomi — умный дом", "iot_cloud"),
    ("io.mi.com", "Xiaomi — умный дом", "iot_cloud"), ("roborock.com", "Roborock", "iot_cloud"),
    ("midea.com", "Midea", "iot_cloud"), ("midea.com.cn", "Midea", "iot_cloud"), ("ezvizlife.com", "EZVIZ — камеры", "iot_cloud"),
    ("hik-connect.com", "Hikvision — камеры", "iot_cloud"), ("imoulife.com", "Imou (Dahua) — камеры", "iot_cloud"),
    ("iot.yandex.net", "Яндекс — умный дом", "iot_cloud"), ("sber-zvuk.com", "Сбер — умные устройства", "iot_cloud"),
    # --- routers
    ("keenetic.io", "Keenetic", "router_cloud"), ("keenetic.com", "Keenetic", "router_cloud"), ("keenetic.net", "Keenetic", "router_cloud"),
    ("netcraze.cloud", "Keenetic (Netcraze)", "router_cloud"), ("netcraze.ru", "Keenetic (Netcraze)", "router_cloud"),
    ("tplinkcloud.com", "TP-Link", "router_cloud"), ("tplinknbu.com", "TP-Link", "router_cloud"), ("tp-link.com", "TP-Link", "router_cloud"),
    # --- push
    ("mtalk.google.com", "Google — push-уведомления Android", "push"), ("push.apple.com", "Apple — push-уведомления", "push"),
    ("vkpns.rustore.ru", "RuStore — push-уведомления", "push"), ("vkpns-dg.rustore.ru", "RuStore — push-уведомления", "push"),
    ("rustore.ru", "RuStore", "app"), ("push.yandex.ru", "Яндекс — push-уведомления", "push"),
    # --- anti-fraud
    ("antibot.wildberries.ru", "Wildberries — антибот", "antifraud"), ("fraudshallnotpass.com", "антифрод рекламной сети", "antifraud"),
    ("hcaptcha.com", "hCaptcha", "antifraud"), ("recaptcha.net", "reCAPTCHA (Google)", "antifraud"),
    ("group-ib.ru", "F.A.C.C.T. / Group-IB — антифрод", "antifraud"), ("fingerprint.com", "Fingerprint", "antifraud"),
    # --- apps, banks, markets
    ("wildberries.ru", "Wildberries", "app"), ("wb.ru", "Wildberries", "app"), ("ozon.ru", "Ozon", "app"),
    ("5ka.ru", "Пятёрочка (X5)", "app"), ("x5.ru", "X5 Group", "app"), ("boosty.to", "Boosty", "app"),
    ("kion.ru", "KION (МТС) — онлайн-кинотеатр", "app"), ("hh.ru", "HeadHunter", "app"),
    ("tildaapi.com", "Tilda — конструктор сайтов", "app"), ("msn.com", "Microsoft — новости и виджеты Windows", "app"),
    ("roblox.com", "Roblox", "game"), ("steampowered.com", "Steam (Valve)", "game"), ("steamstatic.com", "Steam (Valve)", "game"),
    ("steamserver.net", "Steam (Valve)", "game"), ("steamconnecttest.com", "Steam — проверка связи", "connectivity"),
    ("t-bank-app.su", "Т-Банк", "bank"), ("tbank.ru", "Т-Банк", "bank"), ("tinkoff.ru", "Т-Банк", "bank"), ("tmiaf.ru", "Т-Банк", "bank"),
    ("sberbank.ru", "СберБанк", "bank"), ("online.sberbank.ru", "СберБанк Онлайн", "bank"), ("vtb.ru", "ВТБ", "bank"),
    ("alfabank.ru", "Альфа-Банк", "bank"), ("moex.com", "Московская биржа", "market"), ("finance.yahoo.com", "Yahoo Finance", "market"),
    # --- storage
    ("webdav.yandex.ru", "Яндекс Диск", "cloud_storage"), ("disk.yandex.ru", "Яндекс Диск", "cloud_storage"),
    ("icloud.com", "Apple iCloud", "cloud_storage"), ("dropbox.com", "Dropbox", "cloud_storage"),
    ("photos.googleapis.com", "Google Фото", "cloud_storage"), ("drive.google.com", "Google Диск", "cloud_storage"),
    ("onedrive.live.com", "Microsoft OneDrive", "cloud_storage"), ("cloud.mail.ru", "Облако Mail.ru", "cloud_storage"),
    # --- should not be here
    ("peer2profit.global", "Peer2Profit", "proxyware"), ("peer2profit.com", "Peer2Profit", "proxyware"),
    ("traffsoft.com", "Traffsoft", "proxyware"), ("honeygain.com", "Honeygain", "proxyware"), ("pawns.app", "Pawns", "proxyware"),
    ("iproyal.com", "IPRoyal", "proxyware"), ("packetstream.io", "PacketStream", "proxyware"), ("earnapp.com", "EarnApp", "proxyware"),
    ("brightdata.com", "Bright Data", "proxyware"), ("luminati.io", "Bright Data (Luminati)", "proxyware"),
    ("hopto.org", "No-IP", "dyndns"), ("no-ip.com", "No-IP", "dyndns"), ("ddns.net", "No-IP", "dyndns"), ("zapto.org", "No-IP", "dyndns"),
    ("duckdns.org", "DuckDNS", "dyndns"), ("dyndns.org", "DynDNS", "dyndns"), ("3322.org", "3322 DDNS", "dyndns"),
    ("internetwarriors.net", "торрент-трекер", "torrent"), ("opentrackr.org", "торрент-трекер", "torrent"),
    ("jamfcloud.com", "Jamf — MDM", "mdm"), ("manage.microsoft.com", "Microsoft Intune — MDM", "mdm"),
    ("cdnexpress.live", "Browsec VPN", "vpn"), ("cdnnetwork.live", "Browsec VPN", "vpn"), ("fastcontent.xyz", "Browsec VPN", "vpn"),
    ("browsec.com", "Browsec VPN", "vpn"),
    # --- plumbing
    ("ota.nvidia.com", "NVIDIA", "update"), ("windowsupdate.com", "Windows Update", "update"), ("update.microsoft.com", "Windows Update", "update"),
    ("swscan.apple.com", "Apple — обновления", "update"), ("mesu.apple.com", "Apple — обновления", "update"),
    ("lencr.org", "Let’s Encrypt", "cert"), ("ocsp.digicert.com", "DigiCert", "cert"), ("ocsp.pki.goog", "Google Trust Services", "cert"),
    ("ocsp.apple.com", "Apple", "cert"), ("msftconnecttest.com", "Windows", "connectivity"), ("msftncsi.com", "Windows", "connectivity"),
    ("connectivitycheck.gstatic.com", "Android", "connectivity"), ("captive.apple.com", "Apple", "connectivity"),
    ("pool.ntp.org", "NTP", "time"), ("time.windows.com", "Windows", "time"), ("time.apple.com", "Apple", "time"),
    ("yastatic.net", "Яндекс CDN", "cdn"), ("gstatic.com", "Google CDN", "cdn"), ("akamaihd.net", "Akamai CDN", "cdn"),
    ("cloudfront.net", "Amazon CloudFront CDN", "cdn"), ("fbcdn.net", "Meta CDN", "cdn"), ("userapi.com", "VK CDN", "cdn"),
]

# Programs that connect by address, without a name: whose network the address belongs to.
_NETS = [
    ("149.154.160.0/20", "Telegram", "messenger"), ("91.108.0.0/16", "Telegram", "messenger"),
    ("91.105.192.0/23", "Telegram", "messenger"), ("185.76.151.0/24", "Telegram", "messenger"),
    ("104.16.0.0/12", "Cloudflare", "hosting"), ("172.64.0.0/13", "Cloudflare", "hosting"), ("162.158.0.0/15", "Cloudflare", "hosting"),
    ("142.250.0.0/15", "Google", "hosting"), ("172.217.0.0/16", "Google", "hosting"), ("74.125.0.0/16", "Google", "hosting"),
    ("157.240.0.0/16", "Meta (Facebook, WhatsApp, Instagram)", "hosting"),
    ("17.0.0.0/8", "Apple", "hosting"),
]
_NETS = [(ipaddress.ip_network(n), c, k) for n, c, k in _NETS]
_BY_SUFFIX = {s: (c, k) for s, c, k in _DB}
# Owners inferred from the look of the name, not confirmed by a public source.
# They are shown as «предположительно» and never lower the score.
UNSURE = {"tmiaf.ru", "fraudshallnotpass.com", "telecid.ru", "cdnexpress.live", "cdnnetwork.live", "fastcontent.xyz",
          "rtbcdn.ru", "internetwarriors.net", "steamconnecttest.com"}
BENIGN = {"update", "connectivity", "time", "cdn", "cert"}


def lookup(domain):
    """→ {suffix, company, kind, title, data:[…], risk} or None. Longest matching suffix wins."""
    d = (domain or "").lower().strip(".")
    if not d:
        return None
    if is_ip(d):
        try:
            ip = ipaddress.ip_address(d)
        except ValueError:
            return None
        for net, company, kind in _NETS:
            if ip.version == net.version and ip in net:
                title, data, risk = KINDS[kind]
                return {"suffix": str(net), "company": company, "kind": kind, "title": title, "data": list(data),
                        "risk": risk, "sure": True}
        return None
    parts = d.split(".")
    for i in range(len(parts) - 1):
        hit = _BY_SUFFIX.get(".".join(parts[i:]))
        if hit:
            title, data, risk = KINDS[hit[1]]
            suffix = ".".join(parts[i:])
            return {"suffix": suffix, "company": hit[0], "kind": hit[1],
                    "title": title, "data": list(data), "risk": risk, "sure": suffix not in UNSURE}
    return None


def is_ip(host):
    p = (host or "").split(".")
    return (len(p) == 4 and all(x.isdigit() and int(x) < 256 for x in p)) or ":" in (host or "")

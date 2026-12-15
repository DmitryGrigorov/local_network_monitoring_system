"""Owner's settings: Telegram, router protection, alert rules, night watch.

Stored as one JSON document in the `state` table. Secrets (the bot token) are kept as a protected
blob (see secretbox) and never leave the backend: the UI only learns whether one is set.
"""

import copy
import threading

from . import secretbox, store

_lock = threading.RLock()

DEFAULTS = {
    "tg": {"enabled": False, "token": "", "chat_id": ""},
    # что считается поводом для тревоги (журнал + Telegram, если включён)
    "rules": {
        "new_device": True,      # незнакомое устройство в сети
        "risky_port": True,      # у устройства открылся опасный порт
        "weak_wifi": True,       # своя Wi-Fi сеть: слабое шифрование, двойник
        "pc": True,              # этот ПК: брандмауэр, опасные службы
        "router": True,          # роутер: отчёт zb-lansec, sing-box
        "routing": True,         # секции маршрутизации на роутере
        "internet": True,        # интернет и DNS
        "finds": True,           # находки в Telegram: новые устройства, порты, соединения, маячки
        "finds_wifi": False,     # …и новые Wi-Fi точки рядом (их много — по умолчанию выключено)
    },
    # чтение роутера по SSH (только чтение; вход по ключу). host пуст — шлюз текущей сети
    "router": {"enabled": False, "host": "", "user": "root"},
    # ночной дозор: интервал проверок, тихие часы для Telegram не нужны — пишет только о переходах
    # ignore — через запятую: части названий проверок или строк отчёта роутера, о которых не сообщать
    # (известные не-инциденты и то, что оставлено включённым по решению владельца)
    "watch": {"enabled": True, "interval": 300, "summary_hour": 8, "awake": True, "ignore": ""},
    # язык интерфейса (переключатель RU/EN): на нём же уходят Telegram, журнал и CSV; пусто — русский
    "ui": {"lang": ""},
}

_SECRET_PATHS = (("tg", "token"),)


def _merge(base, patch):
    for k, v in patch.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _merge(base[k], v)
        else:
            base[k] = v
    return base


def load():
    """Full settings with defaults filled in. Secrets are still protected blobs."""
    with _lock:
        s = copy.deepcopy(DEFAULTS)
        saved = store.get_state("settings")
        if isinstance(saved, dict):
            _merge(s, saved)
        return s


def secret(section, key):
    return secretbox.reveal(load()[section].get(key) or "")


def public():
    """What the UI may see: no secrets, just «задан / не задан»."""
    s = load()
    for sec, key in _SECRET_PATHS:
        s[sec][key + "_set"] = bool(s[sec].pop(key, ""))
    return s


def _clean(patch):
    """Keep only known sections/keys with the right types — the UI cannot write anything else."""
    out = {}
    for sec, defaults in DEFAULTS.items():
        if not isinstance(patch.get(sec), dict):
            continue
        for key, dv in defaults.items():
            if key not in patch[sec]:
                continue
            v = patch[sec][key]
            if isinstance(dv, bool):
                v = bool(v)
            elif isinstance(dv, int):
                try:
                    v = int(v)
                except (TypeError, ValueError):
                    continue
            else:
                v = str(v or "").strip()[:400]
            out.setdefault(sec, {})[key] = v
    return out


def update(patch):
    """Merge a partial update. An empty secret means «не менять»; {"token_clear": true} стирает."""
    with _lock:
        s = load()
        clean = _clean(patch or {})
        for sec, key in _SECRET_PATHS:
            if sec in clean and key in clean[sec]:
                if clean[sec][key]:
                    clean[sec][key] = secretbox.protect(clean[sec][key])
                else:
                    del clean[sec][key]
            if isinstance((patch or {}).get(sec), dict) and patch[sec].get(key + "_clear"):
                clean.setdefault(sec, {})[key] = ""
        if "ui" in clean and clean["ui"].get("lang") not in ("ru", "en"):
            clean["ui"].pop("lang", None)
        if "watch" in clean:
            w = clean["watch"]
            if "interval" in w:
                w["interval"] = max(60, min(3600, w["interval"]))
            if "summary_hour" in w:
                w["summary_hour"] = max(-1, min(23, w["summary_hour"]))
        _merge(s, clean)
        store.set_state("settings", s)
        return public()

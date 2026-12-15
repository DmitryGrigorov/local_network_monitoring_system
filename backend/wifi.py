"""Passive Wi-Fi survey.

Reads the list of visible access points from the OS:
  * Windows — built-in `netsh wlan show networks mode=bssid`;
  * macOS — CoreWLAN (pyobjc) and, without it, `system_profiler SPAirPortDataType -json`
    (the old `airport -s` tool is gone since macOS 14.4);
  * Linux — `nmcli` (development).
The netsh parser is written to be
locale-tolerant: SSID/BSSID lines and the signal percentage are the same in
every Windows language, so those always work; channel/band/auth labels are
matched against a small English+Russian dictionary and are best-effort.

This is strictly passive: it only reads beacon information the access points
already broadcast. No connection, no injection, no capture.
"""

import hashlib
import json
import platform
import re
import subprocess

_SIGNAL_RE = re.compile(r"(\d{1,3})\s*%")
_MAC_RE = re.compile(r"([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})")
_SSID_RE = re.compile(r"^\s*SSID\s+\d+\s*:\s*(.*)$")
_BSSID_RE = re.compile(r"^\s*BSSID\s+\d+\s*:\s*(.*)$")

# label fragments -> field, for the fields that ARE localized
_CHANNEL_HINTS = ("channel", "анал")        # Channel / Канал
_BAND_HINTS = ("band", "иапаз")             # Band / Диапазон
_RADIO_HINTS = ("radio", "адио")            # Radio type / Тип радио
_AUTH_HINTS = ("authentic", "одлинн")       # Authentication / Проверка подлинности


def is_windows():
    return platform.system().lower().startswith("win")


def is_macos():
    return platform.system() == "Darwin"


# Windows 11 (24H2+) refuses `netsh wlan show networks` while Location services are off and
# prints a hint instead of networks. Detect it by the settings URI, which is the same in every
# language, plus a few words of the message (EN/RU) as a fallback.
LOCATION_SETTINGS_URI = "ms-settings:privacy-location"
MAC_LOCATION_URI = "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices"
MAC_LOCATION_NOTE = ("macOS скрывает имена и адреса сетей: у программы, из которой запущен Bjorn (Терминал, iTerm, "
                     "Python), нет разрешения на геолокацию. Системные настройки → Конфиденциальность и безопасность → "
                     "Службы геолокации: включи их и разреши Терминалу (или Python), потом перезапусти Bjorn. "
                     "Bjorn расположение не читает — macOS требует это разрешение для любого сканирования Wi-Fi.")
LOCATION_NOTE = ("Windows не даёт читать эфир: выключено определение расположения. "
                 "Параметры → Конфиденциальность и защита → Расположение: включи «Службы определения "
                 "расположения» и «Разрешить классическим приложениям доступ к расположению». "
                 "Bjorn расположение не читает — Windows требует это разрешение для любого сканирования Wi-Fi.")
_LOCATION_HINTS = (LOCATION_SETTINGS_URI, "location permission", "location services",
                   "расположени", "местоположени")


def _decode(raw):
    """netsh prints in the console code page (cp866 on Russian Windows, cp437/1252 on English),
    not UTF-8. Try UTF-8 first (strict), then the OEM page, then the ANSI page."""
    for enc in ("utf-8", "cp866", "mbcs" if is_windows() else "latin-1"):
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("utf-8", errors="replace")


def _run_netsh():
    try:
        out = subprocess.run(
            ["netsh", "wlan", "show", "networks", "mode=bssid"],
            capture_output=True, timeout=25,
        )
        return _decode(out.stdout or b"")
    except FileNotFoundError:
        return ""
    except subprocess.TimeoutExpired:
        return ""


def needs_location(text):
    low = (text or "").lower()
    return any(h in low for h in _LOCATION_HINTS) and "bssid" not in low


def _band_from(text):
    if "5" in text and ("ghz" in text.lower() or "ггц" in text.lower()):
        return "5 GHz"
    if "6" in text and ("ghz" in text.lower() or "ггц" in text.lower()):
        return "6 GHz"
    if "2" in text:
        return "2.4 GHz"
    return None


def _band_from_channel(channel):
    if channel is None:
        return None
    if 1 <= channel <= 14:
        return "2.4 GHz"
    if 32 <= channel <= 177:
        return "5 GHz"
    return None


def parse_netsh(text):
    """Turn netsh output into a list of AP dicts."""
    aps = []
    cur_ssid = None
    cur_auth = None
    ap = None

    def flush():
        nonlocal ap
        if ap and ap.get("bssid") and ap.get("signal") is not None:
            if not ap.get("band"):
                ap["band"] = _band_from_channel(ap.get("channel"))
            aps.append(ap)
        ap = None

    for raw in text.splitlines():
        line = raw.rstrip()
        m = _SSID_RE.match(line)
        if m:
            flush()
            cur_ssid = m.group(1).strip()
            cur_auth = None
            continue
        low = line.lower()
        if cur_ssid is not None and any(h in low for h in _AUTH_HINTS) and ":" in line:
            cur_auth = line.split(":", 1)[1].strip() or cur_auth

        m = _BSSID_RE.match(line)
        if m:
            flush()
            mac = _MAC_RE.search(m.group(1))
            ap = {
                "ssid": cur_ssid if cur_ssid else None,
                "bssid": mac.group(1).lower() if mac else None,
                "signal": None, "channel": None, "band": None,
                "radio": None, "auth": cur_auth,
            }
            continue

        if ap is None:
            continue

        # The first «NN%» and the first channel line of a BSSID block are its signal and channel. Windows 11
        # adds a «Bss Load» block below («Channel Utilization: 25 (9 %)») that must not overwrite them.
        if "%" in line and ap["signal"] is None:
            sm = _SIGNAL_RE.search(line)
            if sm:
                ap["signal"] = max(0, min(100, int(sm.group(1))))
        if ap["channel"] is None and any(h in low for h in _CHANNEL_HINTS) and ":" in line:
            cm = re.search(r":\s*(\d{1,3})", line)
            if cm:
                ap["channel"] = int(cm.group(1))
        if any(h in low for h in _BAND_HINTS) and ":" in line:
            ap["band"] = _band_from(line.split(":", 1)[1]) or ap["band"]
        if any(h in low for h in _RADIO_HINTS) and ":" in line:
            ap["radio"] = line.split(":", 1)[1].strip() or ap["radio"]

    flush()
    return aps


def scan():
    """Return (aps, note). `aps` is a list of access-point dicts."""
    if is_windows():
        text = _run_netsh()
        if not text:
            return [], "netsh returned nothing (no Wi-Fi adapter, or WLAN service off)"
        low = text.lower()
        if "no wireless interface" in low or "нет беспровод" in low:
            return [], "No Wi-Fi interface on this machine"
        if needs_location(text):
            return [], LOCATION_NOTE
        aps = parse_netsh(text)
        if not aps:
            return [], "No networks visible right now (try moving / re-scan)"
        return aps, None
    if is_macos():
        return _scan_macos()
    # Linux fallback so the app can be developed/tested there.
    return _scan_linux()


def is_location_note(note):
    return note in (LOCATION_NOTE, MAC_LOCATION_NOTE)


def location_settings_uri():
    return MAC_LOCATION_URI if is_macos() else LOCATION_SETTINGS_URI


# ---- macOS ------------------------------------------------------------------

def rssi_to_pct(rssi):
    """dBm → 0..100 like Windows shows it: -100 dBm = 0 %, -50 dBm and louder = 100 %."""
    try:
        return max(0, min(100, 2 * (int(rssi) + 100)))
    except (TypeError, ValueError):
        return None


def _pseudo_bssid(ssid, channel):
    """system_profiler gives no BSSID: a stable locally-administered id per (SSID, channel)
    so the survey history still works. Starts with 02: — never a real vendor MAC."""
    h = hashlib.sha1(f"{ssid}|{channel}".encode("utf-8")).hexdigest()
    return "02:" + ":".join(h[i:i + 2] for i in range(0, 10, 2))


_MAC_BAND = {1: "2.4 GHz", 2: "5 GHz", 3: "6 GHz"}   # CWChannelBand


def _scan_corewlan():
    """CoreWLAN via pyobjc → (aps, note) or None when pyobjc/CoreWLAN is not installed."""
    try:
        import CoreWLAN  # pyobjc-framework-CoreWLAN
    except ImportError:
        return None
    iface = CoreWLAN.CWWiFiClient.sharedWiFiClient().interface()
    if iface is None:
        return [], "На этом Mac нет Wi-Fi-интерфейса"
    nets, err = iface.scanForNetworksWithName_error_(None, None)
    if err is not None and not nets:
        return [], f"CoreWLAN: {err.localizedDescription()}"
    aps, hidden_ids = [], 0
    for n in nets or []:
        ch = n.wlanChannel()
        chan = int(ch.channelNumber()) if ch is not None else None
        ssid, bssid = n.ssid(), n.bssid()
        if bssid is None:
            hidden_ids += 1
        aps.append({
            "ssid": ssid or None,
            "bssid": (bssid or _pseudo_bssid(ssid or "?", chan)).lower(),
            "signal": rssi_to_pct(n.rssiValue()), "channel": chan,
            "band": _MAC_BAND.get(int(ch.channelBand()) if ch is not None else 0) or _band_from_channel(chan),
            "radio": None, "auth": None,
        })
    if aps and hidden_ids == len(aps):
        # без разрешения на геолокацию macOS отдаёт сети без SSID/BSSID
        return [], MAC_LOCATION_NOTE
    return aps, (None if aps else "Сетей сейчас не видно")


def parse_system_profiler(data):
    """`system_profiler SPAirPortDataType -json` → AP list (no BSSID: pseudo id per SSID+channel)."""
    aps = []
    for item in (data or {}).get("SPAirPortDataType", []):
        for iface in item.get("spairport_airport_interfaces", []):
            nets = list(iface.get("spairport_airport_other_local_wireless_networks", []))
            cur = iface.get("spairport_current_network_information")
            if isinstance(cur, dict):
                nets.append(cur)
            for n in nets:
                ssid = n.get("_name")
                if not ssid or ssid == "<redacted>":
                    ssid = None
                chm = re.match(r"\s*(\d+)(?:\s*\((\d)GHz)?", str(n.get("spairport_network_channel", "")))
                chan = int(chm.group(1)) if chm else None
                band = {"2": "2.4 GHz", "5": "5 GHz", "6": "6 GHz"}.get(chm.group(2)) if chm and chm.group(2) else None
                sm = re.match(r"\s*(-?\d+)\s*dBm", str(n.get("spairport_signal_noise", "")))
                sig = rssi_to_pct(sm.group(1)) if sm else None
                if sig is None:
                    continue
                sec = str(n.get("spairport_security_mode", "")).replace("spairport_security_mode_", "")
                aps.append({"ssid": ssid, "bssid": _pseudo_bssid(ssid or "?", chan), "signal": sig,
                            "channel": chan, "band": band or _band_from_channel(chan),
                            "radio": n.get("spairport_network_phymode"), "auth": sec.replace("_", " ") or None})
    return aps


def _scan_macos():
    r = _scan_corewlan()
    if r is not None:
        return r
    try:
        out = subprocess.run(["system_profiler", "SPAirPortDataType", "-json"],
                             capture_output=True, timeout=40).stdout
        aps = parse_system_profiler(json.loads(out or b"{}"))
    except (OSError, ValueError, subprocess.TimeoutExpired) as e:
        return [], f"system_profiler: {e}"
    if aps and all(a["ssid"] is None for a in aps):
        return [], MAC_LOCATION_NOTE
    return aps, (None if aps else "Сетей не видно (поставь pyobjc-framework-CoreWLAN для полного скана)")


def _scan_linux():
    try:
        out = subprocess.run(
            ["nmcli", "-t", "-f", "BSSID,SSID,SIGNAL,CHAN", "dev", "wifi", "list"],
            capture_output=True, text=True, timeout=20,
        ).stdout
    except Exception:
        return [], "No Wi-Fi scan available on this OS (nmcli missing)"
    aps = []
    for line in out.splitlines():
        # nmcli -t escapes ':' inside a field as '\:' — in the BSSID and in a network name alike
        parts = [p.replace("\\:", ":") for p in re.split(r"(?<!\\):", line)]
        if len(parts) < 4:
            continue
        bssid = parts[0].lower()
        ssid = parts[1] or None
        try:
            signal = int(parts[2])
            chan = int(parts[3]) if parts[3] else None
        except ValueError:
            continue
        aps.append({"ssid": ssid, "bssid": bssid, "signal": signal,
                    "channel": chan, "band": _band_from_channel(chan),
                    "radio": None, "auth": None})
    return aps, (None if aps else "No networks visible")


def parse_current_ssid(text):
    """SSID this PC is connected to, from `netsh wlan show interfaces` (the label «SSID» is not localized;
    the «BSSID» line is skipped)."""
    for line in text.splitlines():
        m = re.match(r"^\s*SSID\s*:\s*(.*\S)\s*$", line)
        if m:
            return m.group(1)
    return None


def current_ssid():
    """Name of the Wi-Fi network this computer is connected to right now, or None."""
    try:
        if is_windows():
            out = subprocess.run(["netsh", "wlan", "show", "interfaces"], capture_output=True, timeout=10)
            return parse_current_ssid(_decode(out.stdout or b""))
        if is_macos():
            try:
                import CoreWLAN
                ssid = CoreWLAN.CWWiFiClient.sharedWiFiClient().interface().ssid()
                if ssid:
                    return str(ssid)
            except Exception:
                pass
            out = subprocess.run(["ipconfig", "getsummary", "en0"], capture_output=True, timeout=10)
            m = re.search(r"^\s*SSID\s*:\s*(.*\S)\s*$", _decode(out.stdout or b""), re.M)
            return m.group(1) if m else None
        out = subprocess.run(["nmcli", "-t", "-f", "active,ssid", "dev", "wifi"], capture_output=True, timeout=10)
        for line in _decode(out.stdout or b"").splitlines():
            if line.startswith(("yes:", "да:")):
                return line.split(":", 1)[1].replace("\\:", ":") or None
    except Exception:
        return None
    return None

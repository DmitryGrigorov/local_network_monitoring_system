# User guide

**English** | [Русский](USER_GUIDE.ru.md)

Network Monitoring System monitors traffic by the routes of your home router. An OpenWrt router with
ZeroBlock sends traffic through routing sections; the app on your computer reads the result — which
device, which server, which section and node, how many bytes — and from that finds tracking, beacons,
unknown devices and breakages, and tells you about them.

Everything the app learns is stored only on this computer, in the `data/` folder. The page is served
only to this computer (`127.0.0.1`). The app changes nothing on the router.

The interface is in Russian. Below, each button or tab is given by its Russian label with a
translation, so you can find it on screen.

> Use it only on your own network and your own devices.

---

## 1. Before you start

**Router**

- **OpenWrt** firmware with **ZeroBlock** installed and at least one routing section.
- The sing-box **Clash API** enabled on `127.0.0.1:9090` (it shows sections, nodes, delays and live
  connections).
- **SSH login by key**, without a password. The app never asks for or stores a password.

Optional, for the full picture:

| Install on the router | What it adds |
|---|---|
| `nlbwmon` | traffic that bypasses the routes ("напрямую", direct) |
| `urllogger` | sites and visits per device |
| conntrack byte accounting (`net.netfilter.nf_conntrack_acct=1`) | bytes up and down per connection |
| the `zb-*` report tools (`zb-lansec`, `zb-beacons`, `zb-traffic`, `zb-urls`, `zb-report`, `zb-delay`, `zb-tgcmd`) | the router's security report, beacons, monthly section traffic, reports sent by the router's Telegram bot |

If something is missing, the block that needs it says so; everything else works.

**Computer**

- Windows 10/11 or macOS 12+, on the same network as the router.
- Python 3.9 or newer. On Windows tick "Add python.exe to PATH" during setup.
- A Wi-Fi adapter (for the Wi-Fi tab).
- Location permission: without it Windows 11 and macOS hide Wi-Fi networks from apps. The app itself
  never reads your location.

---

## 2. Install and start

**Windows:** double-click `run.bat`. The first run installs the dependencies.

**macOS:**

```bash
./run.sh
```

Then allow Location: System Settings → Privacy & Security → Location Services → Terminal (or iTerm,
Python), and run `./run.sh` again.

**By hand on any system:**

```bash
pip install -r requirements.txt
python bjorn.py
```

The browser opens <http://127.0.0.1:8200> by itself.

---

## 3. Connect the router

1. Create an SSH key on the computer if you do not have one:

   ```powershell
   ssh-keygen -t ed25519
   ```

2. Add the public key to the router: LuCI → System → Administration → SSH-Keys, paste the contents of
   `~/.ssh/id_ed25519.pub`.
3. Check that you can log in without a password:

   ```powershell
   ssh root@192.168.1.1
   ```

   Use your router's address. If you get in without a password, you are done.
4. In the app: **Настройки → Защита роутера** (Settings → Router protection) → tick «читать роутер»
   (read the router), enter the address and user → «Сохранить» (Save) → «Проверить связь» (Test).
5. Open the **Роутер** (Router) tab: the table of routing sections appears.

The app logs in only to private addresses of the home network and runs a fixed set of read commands.
The one action on the router is the «в Telegram» button next to a report: it asks the router's bot to
send that report. The router's settings are never changed.

---

## 4. The first ten minutes

1. **Настройки → Роутер и Wi-Fi** (Settings → Router and Wi-Fi): name the network ("Home") and enter
   your Wi-Fi name. The night watch uses it to check encryption and look-alikes.
2. **Устройства и трафик** (Devices and traffic): press «Пересканировать всё» (Rescan everything). Name
   your devices («имя») and mark them as own («своё»). Anything left unmarked counts as unknown.
3. **Настройки → Telegram** (optional): bot token and chat id → «Проверить» (Test). Alerts and the
   morning summary then reach your phone.
4. Leave the app running. Surveillance analysis needs records over time: a few hours at least, a day is
   better.

---

## 5. The tabs

### Обзор (Overview)

The main screen. **«Что происходило»** (What happened) lists open problems with the time each was found,
and those closed in the period. Red is a failure, yellow a warning, blue information. Clicking a row
opens the details. Below are a short summary and the finds of the last 24 hours.

### Дозор (Night watch)

Every 5 minutes the watch checks the internet and DNS, the router (sing-box, nft rules, memory, storage,
ZeroBlock config size, errors in the log), routing sections, devices, Wi-Fi and this PC. Groups with
problems are open, the rest are folded. A message goes out only after two failures in a row and only
about changes: "broke" and "recovered after N".

«Проверить сейчас» (Check now) runs a round at once. While the watch is on, the computer does not go to
sleep. A laptop with its lid closed still sleeps.

### Устройства и трафик (Devices and traffic)

- **Devices** — every device: name, type, address, MAC, online, own, open ports. "Random MAC" marks
  phones that change their address; after a change they look new. The «порты» (ports) button checks
  about 30 well-known ports of that device.
- **«Слежка: что и куда уходит»** (Surveillance: what leaves and where to) — the main tool. Each row is a
  "device → server" pair with a score from 0 to 100, the rhythm, bytes up and down and a guess at what is
  sent. The «подозрительное» (suspicious) filter keeps only what matters. Marks: «своё» (own) removes a
  server from suspicion, «наблюдать» (watch) keeps an eye on it.
- **Programs of this computer** — which program is connected to which server right now.
- **Who searches for devices inside the network** — who sends mDNS and SSDP searches. A speaker or TV
  that searches for "all devices" is mapping your network.
- **Devices: sites, traffic through the proxy and direct** — per device: how much went through the
  ZeroBlock sections, how much directly, which sites.

### Роутер (Router)

- **Routing sections** — one row per ZeroBlock section: the node it uses now, delay, live paths, traffic
  this month. Click a row for its nodes and sites. A red row means no live paths are left and the
  section's sites do not open. «Какой нужен роутер» (Which router you need) repeats the requirements.
- **Router protection** — the router's own report: new devices, access from the internet, router login,
  Wi-Fi, suspicious requests, beacons.
- **Router reports and its Telegram bot** — «показать» (show) prints a report here, «в Telegram» asks
  the router's bot to send it.

### Эфир (Wi-Fi)

Every Wi-Fi network around: name, access point MAC, band, channel, security, signal and its history.
**Coverage map**: type a spot name ("Home", "At the gate"), press «Отметить» (Mark), stay 15–20 seconds,
move to the next spot. The table shows the best signal of each network at each spot. **Channels**
suggests the least crowded channel for your own access point.

### История (History)

Everything found: devices, ports, beacons, outgoing calls, alerts. It is kept even when a device is
removed from the list. Search and CSV export are there.

### Путь (Path)

The game layer: Bjorn the Viking earns experience for scans and finds, rises in rank and collects
badges. It does not affect monitoring.

### Настройки (Settings)

Your Wi-Fi and its password (stored protected on this PC only), Telegram, router access, alert rules,
the night watch: how often to check, the hour of the morning summary, checks not to report.

---

## 6. What to do about a finding

| Finding | What to do |
|---|---|
| The TV calls a content recognition (ACR) service | in the TV settings turn off viewing information services / Live Plus / Smart Interactivity and the advertising ID |
| A speaker or camera streams sound or video at night | check who used it and when; mute the microphone with its button; move the device to a separate guest network |
| A vacuum or camera uploads at night | turn off the cloud features you do not need (maps, cloud video) |
| The PC resells your connection | find the program under "Programs of this computer" and remove it |
| An unknown device on the network | change the Wi-Fi password, turn off WPS, look the device up in the router's list |
| A risky port (Telnet, ADB, RDP) | turn the service off on the device; if it cannot be turned off, cut the device off from the network |
| A look-alike of your Wi-Fi | do not join an open network with your network's name; check that no device joined it by itself |
| A section with no live paths | open the section row and look at its nodes; check the nodes in ZeroBlock |
| A server turns out to be yours and harmless | mark it «своё» (own); it stops rising in suspicion |

---

## 7. Limits

- Traffic content is encrypted. "What is sent" is an informed guess from whose server it is and how much
  leaves at once, not a reading of the data.
- A connection that opens and closes between two looks (once a minute) may be missed.
- Devices behind a second router or a mesh system appear as one address.
- Nothing is recorded while the app is off; traffic from that time is counted to the day of the next
  start.
- Without an OpenWrt router with ZeroBlock you keep the Wi-Fi survey, devices, ports, programs of the PC
  and LAN discovery, but not traffic analysis or routes.

---

## 8. Where the data is

- `data/bjorn.db` — everything the app learned: devices, records, marks, settings.
- `data/journal/YYYY-MM-DD.log` — a plain-text journal per day; files older than 60 days are removed.

To start from scratch, close the app and delete `data/bjorn.db`. These files are not part of the
repository and are never sent anywhere.

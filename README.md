# Network Monitoring System

**English** | [Русский](README.ru.md)

Network Monitoring System shows which device in your home talks to which server, how often, how much
it sends, and through which route of your router. It is a traffic monitor built on the routes of an
**OpenWrt router with ZeroBlock**: ZeroBlock sends traffic through routing sections, and this app reads
the result — device, server, section, node, bytes up and down, rhythm — and turns it into findings you
can act on.

It runs on your computer. Everything it records stays in `data/` on that computer, and the web page is
served on `127.0.0.1` only. Nothing is uploaded; Telegram alerts are sent only if you switch them on.
On the router it only reads.

> The interface is in English and Russian (switch **RU** / **EN** in the header). All screenshots below
> are taken on an invented demo network (`Home`, `192.168.50.x`, made-up devices); no real data is shown.

## What it finds

| Finding | What gives it away | Example from the demo |
|---|---|---|
| A TV that reports what is on screen | calls to an automatic content recognition (ACR) service every minute | TV → `samsungacr.com`, 1,440 times a day |
| A speaker or camera that streams sound or video | a steady upstream for minutes in a row, often at night | speaker → voice server at 3 a.m. |
| A night upload | far more goes up than comes down at night | robot vacuum → vendor cloud, 380 MB overnight |
| Beacons and trackers inside apps | one server at an even interval, even when the interval drifts | phone → app analytics every 10 minutes |
| Someone reselling your internet connection | known bandwidth-sharing services | PC → `node.peer2profit.global` |
| An unknown device on the network | a device nobody marked as own, a new MAC | `192.168.50.77` calling a dynamic DNS service |
| A device that maps your network | mDNS / SSDP searches for "all devices" | speaker searching every 30 seconds |
| A device that opens a port to the internet | a UPnP port-forward request to the router | TV opened port 51413 |
| Risky open ports | Telnet, ADB, RDP, VNC, RTSP, MQTT without a password | vacuum with Telnet, TV with ADB |
| A look-alike of your Wi-Fi | an open network with your network's name nearby | open `Home` at 34% signal |
| A program on the PC that phones home | which program holds which connection | `p2p-helper` → `node.peer2profit.global` |
| A broken route | a routing section with no live paths left | section `Work`: 0 of 2 paths alive |
| Router trouble | sing-box down, nft rules missing, low memory, an oversized config | ZeroBlock config at 999 KB |

What it does **not** do: it does not decrypt traffic, read messages, attack devices or touch other
people's networks. "What is probably sent" is an informed guess from whose server it is and how much
goes out at once, and the app labels it as a guess.

## Screenshots

### Overview: what is wrong right now

![Overview](docs/screenshots/en/overview.png)

Open problems from every source, worst first, with the time each was found: a routing section with no
live paths, Telnet open on the robot vacuum, ADB open on the TV, a look-alike of the home Wi-Fi, an
unknown device. Each row links to the details.

### Surveillance: what leaves the house and where to

![Surveillance](docs/screenshots/en/surveillance.png)

One row per "device → server" pair with a score from 0 to 100, the rhythm, bytes up and down and a guess
at what is sent. Here the PC calls a bandwidth-reselling service every 5 minutes, an unknown device uses
dynamic DNS, the TV reports what is on screen every minute.

![Surveillance details](docs/screenshots/en/surveillance-details.png)

A row opened: why the robot vacuum scored 65 — a vendor cloud, a beacon every 2 minutes, the only device
in the house calling this server, and 240 minutes of steady upload that looks like sound. Mark a server
as own or watch it; marks stay on this computer.

### Programs of this computer

![Programs of this computer](docs/screenshots/en/pc-programs.png)

Which program on the PC is connected to which server right now. The router sees the PC as a whole; only
here a connection is tied to a program.

### Who searches for devices inside the network

![LAN discovery](docs/screenshots/en/lan-discovery.png)

The PC listens to mDNS and SSDP without answering. A speaker or TV that searches for every device is
building a map of your network.

### Devices

![Devices](docs/screenshots/en/devices.png)

Every device on the network with a guess at its type, whether it is online, marked as own, uses a random
MAC, and which risky ports are open.

### Router: routing sections

![Routing sections](docs/screenshots/en/routing.png)

One row per ZeroBlock section: the node it uses now, delay, live paths and traffic this month. The
`Work` section has no live paths, so its sites do not open.

![A routing section opened](docs/screenshots/en/routing-section.png)

A section opened: bytes per node and per site this month.

### Router protection

![Router protection](docs/screenshots/en/router-protection.png)

The router's own security report: a new device, a port opened by UPnP, WPS on, suspicious requests,
active beacons.

### Night watch

![Night watch](docs/screenshots/en/watch.png)

Checks every 5 minutes, grouped; groups with problems are open. Alerts only on changes, after two
failures in a row, with "recovered after N".

### Wi-Fi around you

![Wi-Fi](docs/screenshots/en/air.png)

Every access point in range with band, channel, security and signal history.

![Coverage](docs/screenshots/en/coverage.png)

Coverage map: the best signal of each network at each spot you marked — for finding where a repeater
is needed.

### History

![History](docs/screenshots/en/history.png)

Everything found, newest first: devices, ports, beacons, outgoing calls, alerts. Kept even when a device
is removed from the list.

### Settings

![Settings](docs/screenshots/en/settings.png)

Your Wi-Fi name and password (stored protected on this computer), Telegram, router access, alert rules
and the night watch.

### On a phone screen

| Overview | Surveillance | Routing |
|---|---|---|
| ![Overview on a phone](docs/screenshots/en/mobile-overview.png) | ![Surveillance on a phone](docs/screenshots/en/mobile-surveillance.png) | ![Routing on a phone](docs/screenshots/en/mobile-routing.png) |

## What you need

- **A router running OpenWrt with ZeroBlock installed.** Required: SSH login by key from this computer
  and the sing-box Clash API on `127.0.0.1:9090` (ZeroBlock sets it up). Optional: `nlbwmon` (traffic
  that bypasses the routes), `urllogger` (sites per device), conntrack byte accounting and the `zb-*`
  report tools (router protection, beacons, monthly section traffic). A block whose source is missing
  says so; the rest works.
- **A computer on the same network**: Windows 10/11 or macOS 12+, Python 3.9+, a Wi-Fi adapter.

Without an OpenWrt + ZeroBlock router you still get the Wi-Fi survey, devices, open ports, programs of
the PC and LAN discovery — but no traffic analysis and no routes.

**User guide:** [docs/USER_GUIDE.md](docs/USER_GUIDE.md) — installation, connecting the router, every
tab, and what to do about each finding.

---

# Technical reference

> Formerly **PC-Bjorn**. Some files keep the old name (`bjorn.py`, `data/bjorn.db`); **Bjorn** is still the name of the Viking who lives inside and does the rounds.

The project grew out of a PC port of the *spirit* of
[infinition/Bjorn](https://github.com/infinition/Bjorn) and stays **defensive only**: it does **not**
brute‑force, exploit, capture handshakes, decrypt anyone's traffic, or touch networks that aren't yours.

**Everything stays on this computer.** Observations, device names, marks and settings live in `data/`
(not in the repository, see `.gitignore`); the web UI listens on `127.0.0.1` only, so the details are
visible to the person who runs it and to nobody else. The only outgoing messages are the Telegram
alerts you switch on yourself.

> **Use it only on your own networks and your own property.** Scanning the air for
> beacon info is passive and legal; attacking or joining networks you don't own is not.

## What it does

- **Surveillance analysis ("Surveillance: what leaves and where to")** — once a minute the open connections on the
  router are written down locally (device, server, bytes up / down). From that record every
  «device → server» pair gets a score 0–100 with its reasons: a known tracker, ad network or
  bandwidth-reselling service (built-in knowledge base, `backend/trackers.py`, nothing is downloaded);
  a beacon rhythm even when the interval drifts; a server that is new for this device; a server only
  one device in the house calls; night-time activity; more going up than coming down; a steady
  upstream that looks like voice or video (the check for smart speakers and cameras). You can mark a
  server "own" or "watch" — marks are local.
- **What is probably sent** — always shown as a guess with a confidence level: the content is
  encrypted and nobody but the app and its server sees it. The guess rests on whose server it is and
  on the size of one contact (a 300‑byte «I'm online» mark, a batch of events, an upload).
- **Programs of this computer** — which program is connected to which server right now. Only here can
  a connection be tied to a program: the router sees the computer as a whole.
- **Who searches for devices inside the network** — the computer silently listens to mDNS and SSDP
  announcements (it never answers): this is how speakers, TVs and phones find each other, and how a
  smart speaker «sees the network».
- **Passive Wi‑Fi survey** — lists every access point in range: SSID, BSSID, signal %,
  band (2.4 / 5 GHz), channel, advertised security. Reads only the beacons APs already
  broadcast (via Windows `netsh`). No special adapter or driver needed.
- **Site‑survey mode** — mark where you're standing ("Home", "Workshop", "At the gate"),
  walk around, and it builds a **coverage matrix**: best signal of each network at each
  spot. Exactly the tool for checking Wi‑Fi between two buildings on a property.
- **Signal history** — a sparkline per network so you can watch it rise/fall as you move.
- **LAN inventory** — on demand, finds devices on your own subnet (ping sweep + ARP):
  IP, MAC, hostname. Same data your router's "attached devices" page shows.
- **Tabs** — Overview, Night watch, Devices and traffic, Router, Wi-Fi, History, Path and Settings;
  the tab with a problem shows a counter.
- **Night watch** — every 5 minutes checks everything that has broken before: internet and
  DNS, services that work only through routing, the router (sing-box, nft rules, DNS, WAN, memory,
  storage, config size, duplicate lists, reboots, AmneziaWG handshakes), alive paths per
  routing section, devices, own Wi‑Fi
  and this computer. Only *changes* are reported, after two failures in a row, with a «recovered
  after N» line; a morning summary goes to Telegram. It keeps the computer awake while it is on.
- **Router protection (read-only)** — shows the router's own security report (`zb-lansec show`) and
  its routing sections (Clash API). SSH by key, fixed read-only commands, private
  addresses only; Bjorn changes nothing on the router and never asks for a password.
- **Settings** — per-router label, own Wi‑Fi name and **Wi‑Fi password** (stored protected on this
  computer, shown or copied on click, strength judged locally); Telegram alerts; alert rules;
  per-device rule 🔔 (as everyone / 👁 tell me when it comes and goes / 🔕 keep out of Telegram).
- **Bjorn, the Viking** — XP, ranks, moods and badges as you discover more. Pure fun on
  top of the scanner.
- **Shield bar** — at a glance: risky open ports, devices not marked "own", how many were
  checked, open/WEP networks nearby.
- **Own-device open-port check** — 🔍 tries a plain TCP connect to ~30 well-known ports of the
  devices on *your own private /24* (anything else is refused) and explains each one: Telnet,
  ADB, RDP, VNC, FTP, ttyd = high risk; SMB, RTSP, MQTT, UPnP = check it; the rest = info.
  No banners, no logins, no payloads. Closing a risky port later earns XP ("Shield smith").
- **Device roll** — ✎ name a device, ✓ mark it "own". The LAN is re-checked every 10 min in
  the background; a device never seen before lands in the log as an alert. Randomized
  («private») MACs are tagged — such phones look new after a MAC change.
- **Wi‑Fi channels** — per band, how many neighbours sit on/overlap each channel, weighted
  by loudness, and the calmest channel for your own AP (2.4 GHz: only 1/6/11 proposed).
- **CSV export** — coverage matrix and device list (`;`-separated, opens in Excel as is).

## Requirements

- **Router: OpenWrt with ZeroBlock** for traffic and routing (SSH by key, sing-box Clash API on
  `127.0.0.1:9090`); optional `nlbwmon`, `urllogger`, conntrack byte accounting and the `zb-*` report tools.
- **Windows 10/11** — uses the built‑in `netsh wlan`.
- **macOS 12+** — uses CoreWLAN (installed automatically by `run.sh` as
  `pyobjc-framework-CoreWLAN`); without it falls back to `system_profiler` (no BSSIDs).
  The old `airport -s` tool is gone since macOS 14.4, so it is not used.
- *(Linux works via `nmcli`, for development.)*
- A working Wi‑Fi adapter and **Python 3.9+** (Windows: <https://www.python.org/downloads/>,
  tick *"Add python.exe to PATH"*; macOS: `xcode-select --install` or `brew install python`).
- **Location permission** — both Windows 11 and macOS hide Wi‑Fi networks from apps without it
  (see *Notes & limits*). Bjorn never reads your location; the OS just requires the switch.

## Run

**Windows:** double‑click **`run.bat`** (first run installs dependencies).

**macOS:**

```bash
git clone https://github.com/DmitryGrigorov/local_network_monitoring_system.git
cd local_network_monitoring_system
./run.sh            # first run creates .venv and installs dependencies there
```

Then allow Location for the app you started it from: *System Settings → Privacy & Security →
Location Services → Terminal* (or iTerm / Python), and restart `./run.sh`.

**Any OS, by hand:**

```bash
pip install -r requirements.txt
python bjorn.py
```

Then open <http://127.0.0.1:8200> (it opens automatically). Everything runs locally on
`127.0.0.1`. Nothing is sent anywhere unless you switch Telegram on in Settings — then alerts and
the summary go to your chat through `api.telegram.org` (send-only: Bjorn never polls the bot, so it
can share a bot with other tools). The API refuses requests that do not come from this computer's
own page.

### Leaving it on watch overnight

1. Settings → **Router protection**: tick "read the router", press "Test connection". The computer's SSH
   key must already be accepted by the router (`ssh root@192.168.1.1` works without a password).
2. Settings → **Telegram**: bot token + chat id → "Check" (optional, but then you get alerts
   on the phone and a summary at the hour you set).
3. Settings → **Router and Wi‑Fi**: the name of your Wi‑Fi — the watch then looks for weak encryption
   and look-alike networks.
4. Leave Bjorn running. Windows is asked not to sleep; on a **MacBook** `caffeinate` does the same,
   but a closed lid still sleeps — keep it open and on power.
5. In the morning: **Night watch → What happened** is the timeline; "Summary" is the same as text.
6. **Router → Router reports and its Telegram bot** — the reports of the router's own bot
   (`zb-tgcmd` and the other `zb-*` tools): "show" runs the tool's `show` form and prints the text
   here; "to Telegram" runs `zb-tgcmd bg <name>`, and the router collects the report and sends it with its
   own bot — the one place where Bjorn does more than read; no router setting changes.
7. **Router**: one table of routing sections — the node each uses now, delay, alive paths and bytes
   this month with its nodes and sites (the router's `zb-traffic`). **Devices and traffic**: per device — through the proxy (zb-traffic per
   device and site), directly (nlbwmon minus the proxy; skipped while nlbwmon reports more than the
   internet port carried), sites and pages from urllogger, and the route each site took.
8. Everything is also written to a plain-text journal on this computer, one file per day:
   `data/journal/YYYY-MM-DD.log` ("Log file" shows its path and last lines). Each event and each
   change of state is a line, and every round adds a line of network timings — router, direct sites,
   DNS, each service through the routing. Files older than 60 days are removed. It never leaves the PC.
   A gap (the computer slept) is itself written to the timeline.

## How to survey between two buildings

1. Start Bjorn, type a location name (e.g. **"Home"**) and press **Mark**.
2. Stand there ~15–20 s so a couple of scans land.
3. Walk to the next spot, type its name (**"At the gate"**, **"Workshop"**…), press **Mark**.
4. Repeat along the path between the buildings.
5. Read the **Coverage map of the property** table — each column is a spot, each row a network, each
   cell the best signal there. Weak cells = where you need a repeater / better antenna.

> **Hardware tip:** the laptop's built‑in adapter is enough for a survey. For more range
> between buildings, a USB adapter with an external antenna (e.g. a dual‑band RTL8812AU
> stick) improves sensitivity — the app treats it as just another Wi‑Fi adapter. If the
> real goal is to *link* the two buildings, look at point‑to‑point gear (Ubiquiti
> airMAX / MikroTik) rather than a Wi‑Fi scanner.

## Project layout

```
local_network_monitoring_system/
├─ bjorn.py            # launcher (opens the browser, runs the server)
├─ run.bat             # one‑click start for Windows
├─ run.sh              # start for macOS / Linux (own .venv)
├─ requirements.txt
├─ tests/              # parser + guard tests on sample OS output: python -m unittest discover -s tests
├─ backend/
│  ├─ app.py           # FastAPI app, routes, background scan loops
│  ├─ wifi.py          # passive Wi‑Fi scan (netsh / CoreWLAN / system_profiler / nmcli)
│  ├─ lan.py           # own‑LAN host discovery (ping sweep + ARP), private‑subnet guard
│  ├─ ports.py         # open‑port check of own devices (TCP connect, risk notes)
│  ├─ channels.py      # Wi‑Fi channel congestion
│  ├─ analysis.py      # surveillance score per «device → server»: rhythm, baseline, size, reasons
│  ├─ trackers.py      # built-in knowledge base: whose server it is and what it usually receives
│  ├─ procnet.py       # which program on this computer is connected where
│  ├─ lanwatch.py      # listen-only mDNS / SSDP: who searches for devices inside the network
│  ├─ game.py          # XP / ranks / moods / badges
│  ├─ settings.py      # owner's settings; secretbox.py keeps secrets protected (DPAPI on Windows)
│  ├─ notify.py        # Telegram, send-only
│  ├─ router.py        # read-only SSH to the home router: zb-lansec, Clash API, health counters
│  ├─ guard.py         # checks of this computer and of the own Wi‑Fi
│  ├─ watch.py         # night watch: collectors, debounce, timeline, summary
│  └─ store.py         # SQLite storage (data/bjorn.db)
└─ web/                # single‑page UI (vanilla JS)
```

## Notes & limits

- **macOS hides SSIDs/BSSIDs without Location permission** for the app that runs Bjorn
  (Terminal, iTerm, Python). Bjorn notices networks coming back nameless and shows a button
  that opens *Privacy & Security → Location Services*. The macOS build is tested on sample
  `system_profiler`/`arp` output and a mocked CoreWLAN, not yet on a real Mac — report issues.
- **Windows 11 needs Location services for any Wi‑Fi scan.** If they are off, `netsh` returns a
  hint instead of networks; Bjorn shows it with a button that opens *Settings → Privacy &
  security → Location*. Switch on «Location services» and «Let desktop apps access your
  location». Bjorn itself never reads your location.
- `netsh` output is decoded as UTF‑8, then the console code page (cp866 on Russian Windows).

- `netsh` reflects Windows' most recent scan; results refresh every few seconds while
  WLAN is active. Press the **Wi‑Fi** scan button to nudge a refresh.
- Hidden networks show their BSSID with no name — that's expected.
- Channel/band/security labels are parsed best‑effort across Windows languages; SSID,
  BSSID and signal are always reliable.
- The database in `data/bjorn.db` keeps your history between runs. Delete it to reset
  Bjorn's progress and all readings.

## Deliberately NOT included

No brute force, no exploitation, no file exfiltration, no deauth/handshake capture, no
"zombification" — the offensive parts of the original Bjorn. This is a survey and
monitoring tool for networks you own.

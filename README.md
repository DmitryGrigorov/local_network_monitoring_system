# Network Monitoring System

**Узнай, кто в твоём доме следит за тобой — и куда уходят данные.**

Телевизор каждую минуту сообщает производителю, что у тебя на экране. Пылесос ночью выгружает
сотни мегабайт. Колонка слушает и сама ищет устройства в сети. Компьютер тихо продаёт твой
интернет-канал. Обычный роутер этого не покажет, а Network Monitoring System показывает,
объясняет простыми словами и будит тревогой, когда что-то меняется.

Это **система мониторинга трафика по маршрутам роутера**: роутер на OpenWrt с ZeroBlock раскладывает
трафик по секциям маршрутизации, а приложение на твоём компьютере читает, что из этого вышло: какое
устройство, на какой сервер, через какую секцию и узел, сколько байт туда и обратно, с каким ритмом.

![Обзор: что сейчас не в порядке](docs/screenshots/overview.png)

## Почему это стоит поставить

- **Слежка как на ладони.** Для каждой пары «устройство → сервер» приложение ставит оценку от 0 до 100 и
  объясняет её: известный трекер, ровный ритм «маячка», ночная активность, выгрузка больше приёма,
  ровный поток вверх, похожий на голос или видео.
- **Понятно, что уходит.** Содержимое зашифровано, но по тому, чей это сервер и сколько уходит за раз,
  видно, что это: отметка «я в сети», пакет аналитики, распознавание экрана, выгрузка.
- **Маршруты под контролем.** Одна таблица на все секции ZeroBlock: какой узел работает сейчас,
  задержка, сколько путей живо, сколько трафика прошло за месяц и на какие сайты.
- **Ночной дозор.** Каждые 5 минут проверяются интернет, DNS, роутер, sing-box, секции, устройства,
  Wi‑Fi и этот ПК. Сообщения только о переменах, после двух неудач подряд, с «восстановилось через N».
- **Тревоги в Telegram.** Новое устройство, открытый опасный порт, умерла секция, двойник твоей Wi‑Fi —
  сообщение на телефон и утренняя сводка.
- **Всё остаётся дома.** Данные лежат только на этом компьютере, интерфейс открыт только на
  `127.0.0.1`. Никаких облаков, аккаунтов и подписок. На роутере ничего не меняется — только чтение.

![Слежка: что и куда уходит](docs/screenshots/surveillance.png)

## Что можно обнаружить

| Что | Как это видно | Пример |
|---|---|---|
| Телевизор, который подсматривает экран | обращения каждую минуту к сервису распознавания контента (ACR) | ТВ → samsungacr.com, 1440 раз за сутки |
| Колонку или камеру, которая передаёт звук или видео | ровный поток вверх несколько минут подряд, часто ночью | колонка → голосовой сервер в 3 часа ночи |
| Ночную выгрузку данных | ночью уходит в разы больше, чем приходит | пылесос → облако производителя, 380 МБ ночью |
| Маячки и трекеры в приложениях | один адрес с ровным интервалом, даже если он плавает | телефон → аналитика каждые 10 минут |
| Продажу твоего интернет-канала | известные сервисы перепродажи трафика | ПК → Peer2Profit / Honeygain-подобные сервисы |
| Чужое устройство в сети | устройство без отметки «своё», новый MAC | неизвестный 192.168.50.77 ходит на DuckDNS |
| Устройство, которое составляет карту сети | рассылает поиск mDNS / SSDP «все устройства подряд» | колонка ищет все устройства каждые 30 секунд |
| Устройство, которое открывает себе порт наружу | UPnP-запрос к роутеру на проброс порта | ТВ открыл порт 51413 |
| Опасные открытые порты | Telnet, ADB, RDP, VNC, RTSP, MQTT без пароля | пылесос с Telnet, ТВ с отладкой ADB |
| Двойника твоей Wi‑Fi | открытая сеть с тем же именем рядом | «Home» без пароля с сигналом 34% |
| Программу на ПК, которая звонит домой | какая программа держит соединение с каким сервером | `p2p-helper` → node.peer2profit.global |
| Сломанный маршрут | у секции не осталось живых путей | «Work: нет ответа, 0 из 2» |
| Проблемы роутера | sing-box упал, нет правил nft, кончается память, конфиг слишком большой | «Размер конфига ZeroBlock 999 КБ» |

Чего приложение **не умеет и не делает**: не расшифровывает чужой трафик, не читает переписку, не
атакует устройства и не трогает чужие сети. «Что уходит» — это всегда обоснованная догадка, и она так
и подписана.

## Как это выглядит

| | |
|---|---|
| ![Роутер: секции маршрутизации и защита](docs/screenshots/router.png) | ![Ночной дозор](docs/screenshots/watch.png) |
| **Роутер** — секции ZeroBlock, задержки, живые пути, трафик за месяц и отчёт безопасности роутера | **Дозор** — все проверки по группам, только то, что не в порядке, раскрыто |
| ![Устройства](docs/screenshots/net.png) | ![Эфир](docs/screenshots/air.png) |
| **Устройства и трафик** — кто в сети, что за устройство, опасные порты, куда ходит | **Эфир** — Wi‑Fi сети вокруг, сила сигнала и карта покрытия участка |
| ![История находок](docs/screenshots/log.png) | ![Настройки](docs/screenshots/settings.png) |
| **История** — лента находок: новые устройства, порты, маячки, тревоги | **Настройки** — свой Wi‑Fi, Telegram, вход на роутер, правила тревог |

Все снимки сделаны на выдуманной демо-сети.

## Что нужно

- **Роутер на OpenWrt с установленным ZeroBlock.** Обязательно: SSH-вход по ключу с этого компьютера и
  Clash API sing-box на `127.0.0.1:9090` (его включает ZeroBlock). По желанию: `nlbwmon` (трафик
  напрямую), `urllogger` (сайты по устройствам), учёт байт в conntrack и утилиты отчётов `zb-*`
  (защита роутера, маячки, трафик секций за месяц). Чего нет на роутере, то соответствующий блок
  покажет как «нет», остальное работает.
- **Компьютер в той же сети**: Windows 10/11 или macOS 12+, Python 3.9+, Wi‑Fi адаптер.

Без роутера на OpenWrt + ZeroBlock остаются эфир, устройства, порты, программы ПК и поиск устройств
в сети — без слежки по трафику и маршрутов.

**Инструкция пользователя:** [docs/USER_GUIDE.md](docs/USER_GUIDE.md) — установка, подключение роутера,
каждая вкладка и что делать с находками.

---

# Technical reference

> Formerly **PC-Bjorn**. Some files keep the old name (`bjorn.py`, `data/bjorn.db`); **Bjorn** is still the name of the Viking who lives inside and does the rounds.

A monitor for **your own home network**: which device talks to which server, how regularly, how much
it sends, and how suspicious that looks — plus the Wi‑Fi survey, device inventory and night watch it
started with. It grew out of a PC port of the *spirit* of
[infinition/Bjorn](https://github.com/infinition/Bjorn) and stays **defensive only**: it does **not**
brute‑force, exploit, capture handshakes, decrypt anyone's traffic, or touch networks that aren't yours.

**Everything stays on this computer.** Observations, device names, marks and settings live in `data/`
(not in the repository, see `.gitignore`); the web UI listens on `127.0.0.1` only, so the details are
visible to the person who runs it and to nobody else. The only outgoing messages are the Telegram
alerts you switch on yourself.

> **Use it only on your own networks and your own property.** Scanning the air for
> beacon info is passive and legal; attacking or joining networks you don't own is not.

## What it does

- **Surveillance analysis («Слежка: что и куда уходит»)** — once a minute the open connections on the
  router are written down locally (device, server, bytes up / down). From that record every
  «device → server» pair gets a score 0–100 with its reasons: a known tracker, ad network or
  bandwidth-reselling service (built-in knowledge base, `backend/trackers.py`, nothing is downloaded);
  a beacon rhythm even when the interval drifts; a server that is new for this device; a server only
  one device in the house calls; night-time activity; more going up than coming down; a steady
  upstream that looks like voice or video (the check for smart speakers and cameras). You can mark a
  server «своё» or «наблюдать» — marks are local.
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
- **Site‑survey mode** — mark where you're standing ("Дом", "Мастерская", "У ворот"),
  walk around, and it builds a **coverage matrix**: best signal of each network at each
  spot. Exactly the tool for checking Wi‑Fi between two buildings on a property.
- **Signal history** — a sparkline per network so you can watch it rise/fall as you move.
- **LAN inventory** — on demand, finds devices on your own subnet (ping sweep + ARP):
  IP, MAC, hostname. Same data your router's "attached devices" page shows.
- **Section links** — a sticky bar jumps to every section (Shield, Air, Coverage, Channels, Router,
  Watch, Router protection, Path, Badges, Log, Settings) and highlights where you are.
- **Night watch (🌙 Дозор)** — every 5 minutes checks everything that has broken before: internet and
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
- **Shield bar** — at a glance: risky open ports, devices not marked «своё», how many were
  checked, open/WEP networks nearby.
- **Own-device open-port check** — 🔍 tries a plain TCP connect to ~30 well-known ports of the
  devices on *your own private /24* (anything else is refused) and explains each one: Telnet,
  ADB, RDP, VNC, FTP, ttyd = high risk; SMB, RTSP, MQTT, UPnP = check it; the rest = info.
  No banners, no logins, no payloads. Closing a risky port later earns XP («Кузнец щитов»).
- **Device roll** — ✎ name a device, ✓ mark it «своё». The LAN is re-checked every 10 min in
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

1. Settings → **Защита роутера**: tick «читать роутер», press «Проверить связь». The computer's SSH
   key must already be accepted by the router (`ssh root@192.168.1.1` works without a password).
2. Settings → **Telegram**: bot token + chat id → «Проверить» (optional, but then you get alerts
   on the phone and a summary at the hour you set).
3. Settings → **Роутер и Wi‑Fi**: the name of your Wi‑Fi — the watch then looks for weak encryption
   and look-alike networks.
4. Leave Bjorn running. Windows is asked not to sleep; on a **MacBook** `caffeinate` does the same,
   but a closed lid still sleeps — keep it open and on power.
5. In the morning: **Дозор → Что происходило** is the timeline; «📋 Сводка» is the same as text.
6. **Роутер → Отчёты роутера** — the reports of the router's own bot
   (`zb-tgcmd` and the other `zb-*` tools): «показать» runs the tool's «show» form and prints the text
   here; «в Telegram» runs `zb-tgcmd bg <name>`, and the router collects the report and sends it with its
   own bot — the one place where Bjorn does more than read; no router setting changes.
7. **Роутер**: one table of routing sections — the node each uses now, delay, alive paths and bytes
   this month with its nodes and sites (the router's `zb-traffic`). **Устройства и трафик**: per device — through the proxy (zb-traffic per
   device and site), directly (nlbwmon minus the proxy; skipped while nlbwmon reports more than the
   internet port carried), sites and pages from urllogger, and the route each site took.
8. Everything is also written to a plain-text journal on this computer, one file per day:
   `data/journal/YYYY-MM-DD.log` («📄 Журнал в файле» shows its path and last lines). Each event and each
   change of state is a line, and every round adds a line of network timings — router, direct sites,
   DNS, each service through the routing. Files older than 60 days are removed. It never leaves the PC.
   A gap (the computer slept) is itself written to the timeline.

## How to survey between two buildings

1. Start Bjorn, type a location name (e.g. **«Дом»**) and press **Отметить**.
2. Stand there ~15–20 s so a couple of scans land.
3. Walk to the next spot, type its name (**«У ворот»**, **«Мастерская»**…), press Отметить.
4. Repeat along the path between the buildings.
5. Read the **Карта покрытия** table — each column is a spot, each row a network, each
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
  WLAN is active. Press **↻ Скан Wi‑Fi** to nudge a refresh.
- Hidden networks show their BSSID with no name — that's expected.
- Channel/band/security labels are parsed best‑effort across Windows languages; SSID,
  BSSID and signal are always reliable.
- The database in `data/bjorn.db` keeps your history between runs. Delete it to reset
  Bjorn's progress and all readings.

## Deliberately NOT included

No brute force, no exploitation, no file exfiltration, no deauth/handshake capture, no
"zombification" — the offensive parts of the original Bjorn. This is a survey and
monitoring tool for networks you own.

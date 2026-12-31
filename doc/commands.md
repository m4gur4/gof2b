# Команди

**English:** [below](#commands).

Команди друкують результат і завершуються. Вони зручні для скриптів, для `grep` і для швидкої перевірки без відкривання екрана.

```
gof2b [tui] [--refresh SECONDS]
gof2b list  [--last N | --per-jail N] [--jail NAME]
gof2b find  <ip>
gof2b unban <ip> [--jail NAME] [--yes]
gof2b ban   <ip|subnet|range> [--jail NAME] [--yes]
gof2b stats
gof2b report [-o FILE]
gof2b analyze
gof2b doctor
gof2b version
gof2b license [--libraries]
gof2b help
```

Прапорці можна писати до або після адреси: `gof2b unban 203.0.113.5 --yes` і `gof2b unban --yes 203.0.113.5` рівнозначні.

## list — забанені адреси

```bash
sudo gof2b list                    # усі чинні бани, найновіші вгорі
sudo gof2b list --last 20          # 20 найновіших серед усіх jail-ів
sudo gof2b list --per-jail 5       # 5 найновіших у кожному jail-і
sudo gof2b list --jail sshd        # лише jail sshd
sudo gof2b list --jail sshd --last 10
```

```
BANNED AT            JAIL         IP            BAN#  EXPIRES
2026-12-21 15:30:00  sshd         203.0.113.5   2     in 55m00s
2026-12-21 15:29:00  apache-auth  203.0.113.5   1     in 54m00s
2026-12-21 12:35:00  sshd         198.51.100.7  1     in 21h00m

showing 3 of 2966 bans in 7 jail(s)
```

| Прапорець | Значення |
|---|---|
| `--last N` | лише N найновіших банів |
| `--per-jail N` | N найновіших із кожного jail-а; результат згруповано за jail-ами |
| `--jail NAME` | лише вказаний jail |

`--last` і `--per-jail` разом не вживаються. Стовпці ті самі, що й [на екрані](tui.md#вкладка-bans): `CC` є за наявності бази країн, `BAN#` (котрий це бан адреси) — коли його зберігає база fail2ban. Останній рядок показує, скільки банів виведено й скільки є всього.

## find — де й коли забанена адреса

```bash
sudo gof2b find 203.0.113.5
```

```
203.0.113.5 is banned in 1 jail(s):

BANNED AT            JAIL       IP           BAN#  EXPIRES
2026-12-21 00:31:43  modsecure  203.0.113.5  1     in 8h56m

Why modsecure banned it on 2026-12-21 00:31:43 (ban #1, for 1d00h, 3 failures):

  [Sun Dec 20 10:04:34.029551 2026] [security2:error] [client 203.0.113.5:61370] ModSecurity: Access denied with code 403 ...
  [Sun Dec 20 10:04:38.026557 2026] [security2:error] [client 203.0.113.5:37743] ModSecurity: Access denied with code 403 ...

In the fail2ban log since 2026-12-07 00:42: 4 attempt(s), 1 ban(s), first seen 2026-12-20 10:04:34, last seen 2026-12-21 00:31:42

TIME                 JAIL       EVENT
2026-12-21 00:31:42  modsecure  BAN
2026-12-21 00:31:42  modsecure  attempt
2026-12-21 00:31:42  modsecure  attempt
2026-12-20 10:04:38  modsecure  attempt
2026-12-20 10:04:34  modsecure  attempt
```

Команда перевіряє всі jail-и й показує все, що відомо про адресу, незалежно від того, забанена вона зараз чи ні:

- **де забанена** — jail, час, номер бану (`BAN#`), залишок терміну. Якщо адреса входить у забанену підмережу, це окремий блок `is inside ... banned subnet(s)`. Якщо ніде не забанена, перший рядок — `... is not banned in any jail.`;
- **чому** — блок `Why <jail> banned it`: рядки логу служби, через які спрацював бан, з бази fail2ban;
- **що в лозі fail2ban** — кількість спроб і банів, коли адресу бачили вперше й востаннє, і стрічка подій;
- **сусіди** — скільки ще адрес тієї ж підмережі `/24` забанено.

Докладний опис кожного блоку — в розділі [Деталі адреси](tui.md#деталі-адреси): на екрані вони виглядають так само. Рядки логу команда друкує без перенесення, не довші за 1000 символів: переносить їх уже сам термінал.

Можна шукати й підмережу: `gof2b find 192.0.2.0/24` знайде саме цей запис.

## unban — розбан

```bash
sudo gof2b unban 203.0.113.5               # показати бани, спитати, розбанити всюди
sudo gof2b unban 203.0.113.5 --jail sshd   # лише в jail-і sshd
sudo gof2b unban 203.0.113.5 --yes         # без запитання, для скриптів
```

Спочатку команда друкує те саме, що `find`: у яких jail-ах адреса забанена й коли. Потім питає:

```
Unban 203.0.113.5 from 2 jail(s)? [y/N]
```

Розбан відбувається лише після відповіді `y` або `yes`. Будь-яка інша відповідь, зокрема порожній `Enter`, скасовує.

```
unbanned 203.0.113.5 from sshd
unbanned 203.0.113.5 from apache-auth
```

| Прапорець | Значення |
|---|---|
| `--jail NAME` | розбанити лише у вказаному jail-і |
| `--yes`, `-y` | не питати підтвердження |

Особливі випадки:

- **Адреса ніде не забанена** — команда повідомляє `nothing to unban` і завершується з кодом 1.
- **Адреса входить у забанену підмережу, але сама не забанена** — команда нічого не змінює й підказує розбанити підмережу: `gof2b unban 192.0.2.0/24`.
- **Робота з копією даних (`--db`)** — команда показує бани й відмовляє: розбан можливий лише на сервері.

## ban — бан адреси чи діапазону

```bash
sudo gof2b ban 203.0.113.7                       # показати, спитати jail, спитати ще раз
sudo gof2b ban 203.0.113.0/24 --jail sshd        # jail указано, спитає лише підтвердження
sudo gof2b ban 203.0.113.10-203.0.113.40 --jail sshd --yes   # без запитань, для скриптів
```

Спершу команда друкує все, що відомо про ціль: скільки в ній адрес, якої вона країни (для діапазону — частки країн), чи вже забанена, що про неї є в лозі fail2ban, і попередження. Потім, якщо jail не вказано, пропонує вибрати:

```
203.0.113.0/24: 256 addresses
Countries: CN China 50%, RU Russia 25%, unknown 25%
Not seen in the fail2ban log.

Ban it in which jail?
   1  blacklist              bans for ever, 19 banned now
   2  sshd                   bans for 1d00h, 183 banned now
Jail number (1-2), or Enter to cancel: 2
Ban 203.0.113.0/24 in sshd for 1d00h? [y/N] y
banned 203.0.113.0/24 in sshd
```

Банить лише після відповіді `y` або `yes`; будь-яка інша відповідь, зокрема порожній `Enter`, скасовує.

| Прапорець | Значення |
|---|---|
| `--jail NAME` | у який jail банити; без нього команда спитає |
| `--yes`, `-y` | не питати підтвердження; потребує `--jail` |

Що можна ввести, що програма відмовиться банити і про що попередить — так само, як на екрані: див. [Бан адреси чи діапазону](tui.md#бан-адреси-чи-діапазону). Як і на екрані, програма не банить винятків fail2ban (`ignoreip`, `ignoreself`): якщо ціль є винятком хоча б одного jail-а, команда відмовляє й показує, де саме цей виняток задано. Якщо ціль відмовлено банити, команда нічого не змінює й завершується з кодом 1.

Без `--jail` команда питає jail у терміналі; у скрипті, де вводу немає, jail треба вказати.
## stats — статистика

```bash
sudo gof2b stats
```

```
fail2ban bans as of 2026-12-21 15:35:00
source: 15 log file(s), /var/log/fail2ban.log ...

BANS PER PERIOD

JAIL            1h    2h    6h   24h   48h
sshd             5    11    24    91   148
apache-auth      1     2     5    19    46
TOTAL            6    13    29   110   194
unique IPs       6    13    29   109   190

BANS PER HOUR, LAST 24 HOURS

Dec 20 23:00  #####                                    44
Dec 21 00:00  ######################################## 337
Dec 21 01:00  #####                                    46
...

REPEATEDLY BANNED IPs, LAST 48H

IP           BANS  LAST BAN             JAILS
203.0.113.5  3     2026-12-21 15:30:00  apache-auth, sshd
```

Зміст блоків такий самий, як [на вкладці Stats](tui.md#вкладка-stats).

Якщо є [база країн](data.md#країни-geoip), після таблиці періодів ідуть ще два блоки:

```
BANS BY COUNTRY

COUNTRY            1h  2h   6h  24h   48h  SHARE
SG  Singapore      13  36  101  498  1061    30%
HK  Hong Kong       4   9   30  175   368    10%
...
5 other countries   5   9   15   15    15    <1%
unknown            15  28   76  495  1835    51%

BANS BY JAIL AND COUNTRY, LAST 48H

JAIL                    SG   HK   IN  other    ??  TOTAL
modsecure             1059  367  112     15  1629   3327
sshd                     2    1    7      1   134    148
apache-auth              .    .    .      .    39     46
all jails             1061  368  119     16  1835   3566
```

`SHARE` — частка банів за 48 годин. Крапка в другій таблиці означає нуль, `??` — адреси, яких база не знає.

## analyze — аналіз

```bash
sudo gof2b analyze
```

Спроби за jail-ами, найактивніші незабанені адреси, що дають бани, рецидивісти, забанені адреси за підмережами — за весь наявний лог fail2ban. Як читати таблиці — на сторінці [Аналіз](analysis.md).

## doctor — перевірка налаштувань

```bash
sudo gof2b doctor
```

Шукає типові проблеми в роботі fail2ban і радить, що з ними робити. Завершується з кодом `3`, якщо знайшла проблеми чи попередження. Усі перевірки описано на сторінці [Перевірка налаштувань](doctor.md).

## version — версія

```bash
gof2b version
```

```
gof2b 0.10.0 by Sandy
Copyright (C) 2026 Sandy
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.
```

Те саме робить `gof2b --version`. Версію видно також у першому рядку `gof2b help`, у вікні довідки на екрані (клавіша `?`) і внизу HTML-звіту.

## license — ліцензія

```bash
gof2b license              # повний текст GNU GPL версії 3
gof2b license --libraries  # ліцензії бібліотек, вбудованих у програму
```

Обидва тексти вбудовано в програму, тож вони доступні навіть тоді, коли на сервер скопійовано лише бінарник. Докладніше — на сторінці [Ліцензія](license.md).

## report — HTML-звіт

```bash
sudo gof2b report -o f2b.html
```

Записує стан і статистику в один HTML-файл для браузера. Без `-o` файл називається `gof2b-report.html`. Докладно — в розділі [HTML-звіт](report.md).

## Спільні прапорці

| Прапорець | Значення |
|---|---|
| `--json` | вивід у JSON замість таблиць; для `list`, `find`, `stats`, `analyze`, `doctor` |
| `-o FILE` | файл для HTML-звіту; лише для `report` |
| `--logs PATHS` | звідки читати логи fail2ban: файли, теки або шаблони через кому |
| `--client PATH` | шлях до `fail2ban-client`, якщо його немає в `PATH` |
| `--geoip PATH` | база GeoLite2 `.mmdb` для країн; `off` — без країн. Типово шукається сама, див. [Країни](data.md#країни-geoip) |
| `--db PATH` | працювати з копією бази, не звертаючись до fail2ban |
| `--now TIME` | вважати поточним моментом `TIME`, формат `"2026-12-21 15:35"` або з секундами |
| `-h`, `--help` | коротка довідка |

`--db`, `--logs`, `--now` і `--geoip` докладно описані в розділі [Звідки беруться дані](data.md). Їхні значення можна задати й змінними середовища `GOF2B_DB`, `GOF2B_LOGS`, `GOF2B_NOW`, `GOF2B_GEOIP`; прапорець має перевагу над змінною.

## Країни у виводі

Коли є [база GeoLite2](data.md#країни-geoip), таблиці отримують стовпець `CC` з кодом країни одразу після IP, а `find` пише країну біля адреси:

```
BANNED AT            JAIL       IP              CC  EXPIRES
2026-12-21 15:30:00  modsecure  203.0.113.35    SG  in 23h55m
2026-12-21 15:15:00  sshd       198.51.100.7    -   in 40m00s
```

```
203.0.113.35 (SG) is banned in 1 jail(s):
```

`-` означає, що база цієї адреси не знає. Без бази стовпця немає.

## JSON

Час у JSON записано у форматі RFC 3339 з часовим поясом.

`gof2b list --json` — масив банів:

```json
[
  {
    "jail": "sshd",
    "ip": "203.0.113.5",
    "time": "2026-12-21T15:30:00+02:00",
    "bantime_sec": 3600
  }
]
```

`bantime_sec` — тривалість бану в секундах; `-1` означає безстроковий; якщо тривалість невідома, поля немає. `country` — код країни; поля немає, коли бази GeoIP немає або вона адреси не знає. Те саме поле `country` мають `find --json` (для самої адреси, для банів та історії) і `top_ips` у `stats --json`; у `stats --json` ще є `geoip` — назва й дата бази. Поле `bancount` (котрий це бан адреси) з'являється, лише коли дані взято з бази.

`gof2b find <ip> --json`:

```json
{
  "ip": "203.0.113.5",
  "banned": [ { "jail": "sshd", "ip": "203.0.113.5", "time": "...", "bantime_sec": 3600 } ],
  "covered_by_subnet": [],
  "evidence": [
    {
      "jail": "sshd", "time": "...", "bantime_sec": 3600, "bancount": 2, "failures": 5,
      "lines": [ "Dec 21 15:29:58 host sshd[812]: Failed password for root from 203.0.113.5 port 4711 ssh2" ]
    }
  ],
  "history": [ { "jail": "sshd", "ip": "203.0.113.5", "time": "..." } ],
  "history_since": "2026-12-07T00:42:26+02:00",
  "events": [ { "kind": "ban", "time": "...", "jail": "sshd", "ip": "203.0.113.5" } ],
  "attempts": 5,
  "first_seen": "...",
  "last_seen": "...",
  "subnet": "203.0.113.0/24",
  "neighbours": [ "203.0.113.9" ]
}
```

- `evidence` — причина: для кожного jail-а останній бан із бази fail2ban і рядки логу служби (`lines`) повністю, без обрізання.
- `history` — бани адреси з логу; `events` — усі події про неї, найновіші перші. `kind` буває `found` (спроба), `ban`, `unban`, `restore`, `increase` (подовження терміну), `already-banned`.
- `attempts`, `first_seen`, `last_seen` — підсумок за логом.
- `neighbours` — інші забанені адреси підмережі `subnet`.

`gof2b stats --json`:

```json
{
  "generated": "2026-12-21T15:35:00+02:00",
  "source": "15 log file(s), /var/log/fail2ban.log ...",
  "history_start": "2026-12-07T00:42:26+02:00",
  "periods": ["1h", "2h", "6h", "24h", "48h"],
  "jails": [ { "jail": "sshd", "bans": { "1h": 5, "2h": 11, "6h": 24, "24h": 91, "48h": 148 } } ],
  "total": { "1h": 6, "2h": 13, "6h": 29, "24h": 110, "48h": 194 },
  "unique_ips": { "1h": 6, "2h": 13, "6h": 29, "24h": 109, "48h": 190 },
  "hourly": [ { "start": "2026-12-19T16:00:00+02:00", "bans": 53, "jails": { "apache-auth": 49, "sshd": 4 } } ],
  "top_ips": [ { "ip": "203.0.113.5", "bans": 3, "jails": ["apache-auth", "sshd"], "last_ban": "..." } ]
}
```

З базою країн у `stats --json` є також масив `countries` — усі країни, від найбільшої кількості банів за 48 годин:

```json
"countries": [
  {
    "country": "SG",
    "name": "Singapore",
    "bans": { "1h": 13, "2h": 36, "6h": 101, "24h": 498, "48h": 1061 },
    "unique_ips": 1003,
    "jails": { "modsecure": 1059, "sshd": 2 }
  }
]
```

`country` порожній для адрес, яких база не знає; `jails` — бани за 48 годин за jail-ами. Без бази цього масиву немає.

`hourly` містить 48 годин, від найдавнішої до поточної. `jails` у кожній годині — розбивка по jail-ах; для години без банів цього поля немає. Графік у терміналі показує з них останні 24.

Приклади для скриптів:

```bash
# скільки банів видано за останню годину
sudo gof2b stats --json | jq '.total["1h"]'

# адреси, забанені за 48 годин більше одного разу
sudo gof2b stats --json | jq -r '.top_ips[].ip'

# усі забанені адреси jail-а sshd, по одній на рядок
sudo gof2b list --jail sshd --json | jq -r '.[].ip'
```

## Коди завершення

| Код | Значення |
|---|---|
| `0` | успіх |
| `1` | помилка під час роботи: fail2ban недоступний, немає прав, нічого розбанювати, розбан чи бан скасовано, відмовлено або не вдався |
| `2` | помилка в командному рядку: невідома команда чи прапорець, хибна адреса |
| `3` | лише `doctor`: перевірка знайшла проблеми або попередження |

Помилки й попередження друкуються в stderr, результат — у stdout.

---

# Commands

**Українською:** [вгорі](#).

The commands print their result and exit. They suit scripts, `grep`, and a quick look without opening the screen.

```
gof2b [tui] [--refresh SECONDS]
gof2b list  [--last N | --per-jail N] [--jail NAME]
gof2b find  <ip>
gof2b unban <ip> [--jail NAME] [--yes]
gof2b ban   <ip|subnet|range> [--jail NAME] [--yes]
gof2b stats
gof2b report [-o FILE]
gof2b analyze
gof2b doctor
gof2b version
gof2b license [--libraries]
gof2b help
```

Flags may come before or after the address: `gof2b unban 203.0.113.5 --yes` and `gof2b unban --yes 203.0.113.5` are the same.

## list: banned addresses

```bash
sudo gof2b list                    # every ban in force, the newest on top
sudo gof2b list --last 20          # the 20 newest across all jails
sudo gof2b list --per-jail 5       # the 5 newest in each jail
sudo gof2b list --jail sshd        # the sshd jail only
sudo gof2b list --jail sshd --last 10
```

```
BANNED AT            JAIL         IP            BAN#  EXPIRES
2026-12-21 15:30:00  sshd         203.0.113.5   2     in 55m00s
2026-12-21 15:29:00  apache-auth  203.0.113.5   1     in 54m00s
2026-12-21 12:35:00  sshd         198.51.100.7  1     in 21h00m

showing 3 of 2966 bans in 7 jail(s)
```

| Flag | Meaning |
|---|---|
| `--last N` | only the N newest bans |
| `--per-jail N` | the N newest of each jail, grouped by jail |
| `--jail NAME` | only the jail named |

`--last` and `--per-jail` do not go together. The columns are the same as [on the screen](tui.md#bans-tab): `CC` with a country database, `BAN#` (which ban of the address it is) when the fail2ban database keeps it. The last line tells how many bans are shown and how many there are.

## find: everything about an address

```bash
sudo gof2b find 203.0.113.5
```

```
203.0.113.5 is banned in 1 jail(s):

BANNED AT            JAIL       IP           BAN#  EXPIRES
2026-12-21 00:31:43  modsecure  203.0.113.5  1     in 8h56m

Why modsecure banned it on 2026-12-21 00:31:43 (ban #1, for 1d00h, 3 failures):

  [Sun Dec 20 10:04:34.029551 2026] [security2:error] [client 203.0.113.5:61370] ModSecurity: Access denied with code 403 ...
  [Sun Dec 20 10:04:38.026557 2026] [security2:error] [client 203.0.113.5:37743] ModSecurity: Access denied with code 403 ...

In the fail2ban log since 2026-12-07 00:42: 4 attempt(s), 1 ban(s), first seen 2026-12-20 10:04:34, last seen 2026-12-21 00:31:42

TIME                 JAIL       EVENT
2026-12-21 00:31:42  modsecure  BAN
2026-12-21 00:31:42  modsecure  attempt
2026-12-21 00:31:42  modsecure  attempt
2026-12-20 10:04:38  modsecure  attempt
2026-12-20 10:04:34  modsecure  attempt
```

The command checks every jail and shows everything known about the address, whether it is banned now or not:

- **where it is banned** — the jail, the time, the ban number (`BAN#`), the time left. If the address lies in a banned subnet, a separate `is inside ... banned subnet(s)` part says so. If it is not banned anywhere, the first line reads `... is not banned in any jail.`;
- **why** — the `Why <jail> banned it` part: the lines of the service's log that triggered the ban, from the fail2ban database;
- **what the fail2ban log says** — the number of attempts and bans, when the address was first and last seen, and its events;
- **neighbours** — how many more addresses of the same `/24` subnet are banned.

Each part is described in detail under [Address details](tui.md#address-details): it looks the same on the screen. The command prints the log lines unwrapped, up to 1000 characters each: the terminal wraps them itself.

A subnet can be looked up too: `gof2b find 192.0.2.0/24` finds that very entry.

## unban: lifting a ban

```bash
sudo gof2b unban 203.0.113.5               # show the bans, ask, unban everywhere
sudo gof2b unban 203.0.113.5 --jail sshd   # only in the sshd jail
sudo gof2b unban 203.0.113.5 --yes         # without asking, for scripts
```

First the command prints the same as `find`: the jails the address is banned in, and since when. Then it asks:

```
Unban 203.0.113.5 from 2 jail(s)? [y/N]
```

It unbans only on the answer `y` or `yes`. Any other answer, a bare `Enter` included, cancels.

```
unbanned 203.0.113.5 from sshd
unbanned 203.0.113.5 from apache-auth
```

| Flag | Meaning |
|---|---|
| `--jail NAME` | unban only in the jail named |
| `--yes`, `-y` | do not ask for confirmation |

Special cases:

- **The address is not banned anywhere** — the command says `nothing to unban` and exits with status 1.
- **The address lies in a banned subnet but is not banned itself** — the command changes nothing and suggests unbanning the subnet: `gof2b unban 192.0.2.0/24`.
- **Working from a copy of the data (`--db`)** — the command shows the bans and refuses: unbanning is possible only on the server.

## ban: banning an address or a range

```bash
sudo gof2b ban 203.0.113.7                       # show, ask the jail, ask once more
sudo gof2b ban 203.0.113.0/24 --jail sshd        # the jail given: asks only to confirm
sudo gof2b ban 203.0.113.10-203.0.113.40 --jail sshd --yes   # no questions, for scripts
```

First the command prints everything known about the target: how many addresses it holds, its country (the countries' shares for a range), whether it is banned already, what the fail2ban log has about it, and the warnings. Then, when no jail is given, it asks you to choose:

```
203.0.113.0/24: 256 addresses
Countries: CN China 50%, RU Russia 25%, unknown 25%
Not seen in the fail2ban log.

Ban it in which jail?
   1  blacklist              bans for ever, 19 banned now
   2  sshd                   bans for 1d00h, 183 banned now
Jail number (1-2), or Enter to cancel: 2
Ban 203.0.113.0/24 in sshd for 1d00h? [y/N] y
banned 203.0.113.0/24 in sshd
```

It bans only on the answer `y` or `yes`; any other answer, a bare `Enter` included, cancels.

| Flag | Meaning |
|---|---|
| `--jail NAME` | the jail to ban in; without it the command asks |
| `--yes`, `-y` | do not ask for confirmation; needs `--jail` |

What you can type, what the program refuses to ban and what it warns about is the same as on the screen: see [Banning an address or a range](tui.md#banning-an-address-or-a-range). As on the screen, the program does not ban the exceptions of fail2ban (`ignoreip`, `ignoreself`): when the target is an exception of even one jail, the command refuses and shows where exactly that exception is set. When it refuses a target, the command changes nothing and exits with status 1.

Without `--jail` the command asks for the jail in the terminal; in a script, with no input, give the jail.
## stats: statistics

```bash
sudo gof2b stats
```

```
fail2ban bans as of 2026-12-21 15:35:00
source: 15 log file(s), /var/log/fail2ban.log ...

BANS PER PERIOD

JAIL            1h    2h    6h   24h   48h
sshd             5    11    24    91   148
apache-auth      1     2     5    19    46
TOTAL            6    13    29   110   194
unique IPs       6    13    29   109   190

BANS PER HOUR, LAST 24 HOURS

Dec 20 23:00  #####                                    44
Dec 21 00:00  ######################################## 337
Dec 21 01:00  #####                                    46
...

REPEATEDLY BANNED IPs, LAST 48H

IP           BANS  LAST BAN             JAILS
203.0.113.5  3     2026-12-21 15:30:00  apache-auth, sshd
```

The parts are the same as [on the Stats tab](tui.md#stats-tab).

With a [country database](data.md#countries-geoip), two more parts follow the periods:

```
BANS BY COUNTRY

COUNTRY            1h  2h   6h  24h   48h  SHARE
SG  Singapore      13  36  101  498  1061    30%
HK  Hong Kong       4   9   30  175   368    10%
...
5 other countries   5   9   15   15    15    <1%
unknown            15  28   76  495  1835    51%

BANS BY JAIL AND COUNTRY, LAST 48H

JAIL                    SG   HK   IN  other    ??  TOTAL
modsecure             1059  367  112     15  1629   3327
sshd                     2    1    7      1   134    148
apache-auth              .    .    .      .    39     46
all jails             1061  368  119     16  1835   3566
```

`SHARE` is the share of the bans of 48 hours. In the second table a dot means zero, and `??` stands for the addresses the database does not know.

## analyze: analysis

```bash
sudo gof2b analyze
```

Attempts by jail, the busiest addresses that are not banned, what bans achieve, repeat offenders, banned addresses by subnet, over the whole fail2ban log at hand. How to read the tables: [Analysis](analysis.md#analysis).

## doctor: setup check-up

```bash
sudo gof2b doctor
```

Looks for the usual troubles in the way fail2ban works and advises what to do about them. It exits with status `3` when it finds problems or warnings. Every check is described under [Setup check-up](doctor.md#setup-check-up-doctor).

## version: the version and licence notice

```bash
gof2b version
```

```
gof2b 0.10.0 by Sandy
Copyright (C) 2026 Sandy
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.
```

`gof2b --version` does the same. The version also shows in the first line of `gof2b help`, in the help window of the screen (the `?` key) and at the bottom of the HTML report.

## license: the licence

```bash
gof2b license              # the full text of the GNU GPL version 3
gof2b license --libraries  # the licences of the libraries built into the program
```

Both texts are built into the program, so they are at hand even when only the binary was copied to the server. More under [License](license.md#license).

## report: HTML report

```bash
sudo gof2b report -o f2b.html
```

Writes the state and the statistics to one HTML file for the browser. Without `-o` the file is named `gof2b-report.html`. In detail: [HTML report](report.md#html-report).

## Common flags

| Flag | Meaning |
|---|---|
| `--json` | JSON output instead of tables; for `list`, `find`, `stats`, `analyze`, `doctor` |
| `-o FILE` | the file of the HTML report; `report` only |
| `--logs PATHS` | where to read the fail2ban logs: files, folders or patterns, separated by commas |
| `--client PATH` | the path of `fail2ban-client` when it is not in `PATH` |
| `--geoip PATH` | a GeoLite2 `.mmdb` database for the countries; `off` for none. By default it is looked for; see [Countries](data.md#countries-geoip) |
| `--db PATH` | work from a copy of the database, without asking fail2ban |
| `--now TIME` | take `TIME` as the current moment, as `"2026-12-21 15:35"` or with seconds |
| `-h`, `--help` | short help |

`--db`, `--logs`, `--now` and `--geoip` are described in detail under [Where the data comes from](data.md#where-the-data-comes-from). The environment variables `GOF2B_DB`, `GOF2B_LOGS`, `GOF2B_NOW` and `GOF2B_GEOIP` set them too; a flag wins over a variable.

## Countries in the output

With a [GeoLite2 database](data.md#countries-geoip), the tables get a `CC` column with the country code right after the IP, and `find` writes the country next to the address:

```
BANNED AT            JAIL       IP              CC  EXPIRES
2026-12-21 15:30:00  modsecure  203.0.113.35    SG  in 23h55m
2026-12-21 15:15:00  sshd       198.51.100.7    -   in 40m00s
```

```
203.0.113.35 (SG) is banned in 1 jail(s):
```

`-` means the database does not know the address. Without a database there is no such column.

## JSON output

Times in JSON are in RFC 3339 format, with the time zone.

`gof2b list --json` gives an array of bans:

```json
[
  {
    "jail": "sshd",
    "ip": "203.0.113.5",
    "time": "2026-12-21T15:30:00+02:00",
    "bantime_sec": 3600
  }
]
```

`bantime_sec` is the length of the ban in seconds; `-1` means a ban without end; when the length is unknown the field is left out. `country` is the country code; it is left out when there is no GeoIP database or it does not know the address. `find --json` has the same `country` field (for the address itself, its bans and its history), and so do the `top_ips` of `stats --json`; `stats --json` also has `geoip`, the name and date of the database. The `bancount` field (which ban of the address it is) appears only when the data comes from the database.

`gof2b find <ip> --json`:

```json
{
  "ip": "203.0.113.5",
  "banned": [ { "jail": "sshd", "ip": "203.0.113.5", "time": "...", "bantime_sec": 3600 } ],
  "covered_by_subnet": [],
  "evidence": [
    {
      "jail": "sshd", "time": "...", "bantime_sec": 3600, "bancount": 2, "failures": 5,
      "lines": [ "Dec 21 15:29:58 host sshd[812]: Failed password for root from 203.0.113.5 port 4711 ssh2" ]
    }
  ],
  "history": [ { "jail": "sshd", "ip": "203.0.113.5", "time": "..." } ],
  "history_since": "2026-12-07T00:42:26+02:00",
  "events": [ { "kind": "ban", "time": "...", "jail": "sshd", "ip": "203.0.113.5" } ],
  "attempts": 5,
  "first_seen": "...",
  "last_seen": "...",
  "subnet": "203.0.113.0/24",
  "neighbours": [ "203.0.113.9" ]
}
```

- `evidence` — the reason: for each jail, the last ban from the fail2ban database and the lines of the service's log (`lines`) in full, not cut.
- `history` — the bans of the address from the log; `events` — everything about it, the newest first. `kind` is `found` (an attempt), `ban`, `unban`, `restore`, `increase` (a longer term) or `already-banned`.
- `attempts`, `first_seen`, `last_seen` — the summary from the log.
- `neighbours` — the other banned addresses of `subnet`.

`gof2b stats --json`:

```json
{
  "generated": "2026-12-21T15:35:00+02:00",
  "source": "15 log file(s), /var/log/fail2ban.log ...",
  "history_start": "2026-12-07T00:42:26+02:00",
  "periods": ["1h", "2h", "6h", "24h", "48h"],
  "jails": [ { "jail": "sshd", "bans": { "1h": 5, "2h": 11, "6h": 24, "24h": 91, "48h": 148 } } ],
  "total": { "1h": 6, "2h": 13, "6h": 29, "24h": 110, "48h": 194 },
  "unique_ips": { "1h": 6, "2h": 13, "6h": 29, "24h": 109, "48h": 190 },
  "hourly": [ { "start": "2026-12-19T16:00:00+02:00", "bans": 53, "jails": { "apache-auth": 49, "sshd": 4 } } ],
  "top_ips": [ { "ip": "203.0.113.5", "bans": 3, "jails": ["apache-auth", "sshd"], "last_ban": "..." } ]
}
```

With a country database, `stats --json` also has a `countries` array: every country, from the most bans in 48 hours down:

```json
"countries": [
  {
    "country": "SG",
    "name": "Singapore",
    "bans": { "1h": 13, "2h": 36, "6h": 101, "24h": 498, "48h": 1061 },
    "unique_ips": 1003,
    "jails": { "modsecure": 1059, "sshd": 2 }
  }
]
```

`country` is empty for the addresses the database does not know; `jails` holds the bans of 48 hours by jail. Without a database the array is not there.

`hourly` holds 48 hours, from the oldest to the current one. `jails` in each hour is the split by jail; an hour without bans has no such field. The chart in the terminal shows the last 24 of them.

Examples for scripts:

```bash
# how many bans were issued in the last hour
sudo gof2b stats --json | jq '.total["1h"]'

# the addresses banned more than once in 48 hours
sudo gof2b stats --json | jq -r '.top_ips[].ip'

# every address banned in the sshd jail, one per line
sudo gof2b list --jail sshd --json | jq -r '.[].ip'
```

## Exit codes

| Code | Meaning |
|---|---|
| `0` | success |
| `1` | an error at run time: fail2ban unreachable, no rights, nothing to unban, an unban or ban cancelled, refused or failed |
| `2` | a command line error: an unknown command or flag, a wrong address |
| `3` | `doctor` only: the check-up found problems or warnings |

Errors and warnings go to stderr, the result to stdout.

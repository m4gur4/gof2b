# Аналіз

**English:** [below](#analysis).

Аналіз відповідає на питання, на які проста статистика банів не відповідає: скільки було спроб, чи зупиняють бани порушників, хто повертається знову й знову, і чи не варто банити цілі підмережі.

Де його подивитися:

```bash
sudo gof2b analyze          # у терміналі
sudo gof2b analyze --json   # для скриптів
```

- на інтерактивному екрані — вкладка **3 Analysis**;
- в [HTML-звіті](report.md) — розділи після перевірки налаштувань.

Аналіз читає весь лог fail2ban, який є на сервері, а не лише останні 48 годин. Перший рядок показує, від якого моменту:

```
fail2ban analysis as of 2026-12-21 15:35:00
log analysed since 2026-12-07 00:42:38 (14d14h)
```

Якщо fail2ban не пише лог у файл, доступні лише два останні розділи — рецидивісти й підмережі: їм досить списку чинних банів.

## Примітка про перечитані рядки

```
NOTE: 96514 attempts logged right after log rotation are left out: old lines read again, see gof2b doctor
```

Якщо jail стежить ще й за ротованими копіями своїх логів, під час ротації він перечитує вчорашній лог, і fail2ban записує тисячі «спроб» за кілька секунд. Це не нові спроби, тому аналіз їх відкидає і повідомляє, скільки відкинув. Саму проблему описує [перевірка налаштувань](doctor.md#jail-и-читають-ротовані-копії-логів).

Бани, видані в ці хвилини, лишаються в підрахунках: fail2ban їх справді видав.

## Attempts by jail — спроби за jail-ами

```
JAIL          1h   24h    48h  TOTAL  ADDRESSES   BANS  ATTEMPTS PER BAN
modsecure    680  9722  18348  89538      61476  17231               5.2
sshd          17   346    571   4321       1061   1055               4.1
```

Спроба — це одне спрацювання фільтра jail-а: один рядок у логу служби, який фільтр визнав порушенням.

| Стовпець | Значення |
|---|---|
| `1h`, `24h`, `48h` | спроб за останню годину, добу, дві доби |
| `TOTAL` | спроб за весь проаналізований лог |
| `ADDRESSES` | скільки різних адрес робили спроби |
| `BANS` | банів за весь лог |
| `ATTEMPTS PER BAN` | у середньому спроб на один бан |

`ATTEMPTS PER BAN` близьке до `maxretry` означає, що майже кожен, хто почав, доходить до бану. Набагато більше значення — що більшість адрес робить одну-дві спроби й зникає, не дотягнувши до порога.

## Most attempts, not banned — найактивніші незабанені

Десять адрес з найбільшою кількістю спроб за останню добу, які зараз не забанені в цьому jail-і. Це ті, хто тримається трохи нижче порога, або чий бан уже закінчився.

Якщо тут постійно ті самі адреси з великою кількістю спроб, поріг `maxretry` для цього jail-а зависокий або вікно `findtime` закоротке.

## What bans achieve — що дають бани

```
JAIL         BANS  KEPT TRYING   CAME BACK  NOT SEEN AGAIN
modsecure   17231      3 (<1%)  5269 (31%)     11959 (69%)
sshd         1055       0 (0%)   155 (15%)       900 (85%)
all jails   19002      9 (<1%)  5518 (29%)     13475 (71%)
```

Для кожного бану з логу gof2b дивиться, що адреса робила далі, і відносить бан до однієї з трьох груп.

| Група | Що сталося | Як розуміти |
|---|---|---|
| `KEPT TRYING` | спроби від адреси записувалися й далі, пізніше ніж за хвилину після бану | бан не блокує. Перевірте дію бану: порт, ланцюжок файрвола; якщо сервіс стоїть за проксі чи CDN, файрвол бачить адресу проксі, а не порушника |
| `CAME BACK` | бан закінчився, і адреса з'явилася знову | наполегливий порушник. Для таких корисне подовження банів (`bantime.increment`) |
| `NOT SEEN AGAIN` | після бану від адреси нічого | або бан подіяв, або адреса була одноразова й більше б не прийшла |

Перша хвилина після бану не рахується: запити, які вже були в дорозі, встигають потрапити в лог.

Велика частка `NOT SEEN AGAIN` разом із малим `ATTEMPTS PER BAN` — ознака того, що jail банить одноразові адреси, наприклад пул проксі з ротацією. Бани тоді нічого не дають, а таблиця файрвола росте.

Бани, зроблені нещодавно, природно потрапляють у `NOT SEEN AGAIN`: адреса ще не мала часу повернутися.

## Bans in force by number of bans — чинні бани за кількістю банів

```
TIMES BANNED   BANS IN FORCE  SHARE
1 (first ban)            840    28%
2                        761    26%
3                        591    20%
4                        266     9%
5 or more                508    17%
```

Скільки разів fail2ban уже банив кожну з адрес, забанених зараз. Багато адрес із 3 і більше банами означає, що ті самі порушники повертаються.

Кількість банів береться з бази fail2ban. Рядок `unknown` — адреси, про які база її не зберегла.

## Most often banned — найчастіше забанені

Десять чинних банів з найбільшим номером: адреса, jail, котрий це бан, коли видано, тривалість і коли закінчиться. При ввімкненому `bantime.increment` тривалість росте з кожним баном, тому тут видно найдовші терміни.

## Banned addresses by subnet — забанені адреси за підмережами

```
SUBNET            BANNED  OF 256  JAILS
203.0.113.0/24        75     29%  modsecure
198.51.100.0/24       72     28%  modsecure
```

Підмережі `/24`, у яких забанено щонайменше чотири адреси: скільки адрес, яка це частка від 256 і в яких jail-ах. Показано 15 найбільших; у примітці над таблицею видно, скільки таких підмереж усього.

Багато забанених адрес в одній підмережі зазвичай означає одного оператора: хмару, хостинг або пул проксі. Замість десятків окремих банів таку підмережу можна забанити одним записом:

```bash
sudo fail2ban-client set modsecure banip 203.0.113.0/24
```

Якщо підмережа вже забанена цілком у якомусь jail-і, це позначено в стовпці `JAILS`: `whole subnet banned in ip-blacklist`.

Враховуються лише адреси IPv4.

## JSON

`gof2b analyze --json` повертає ті самі таблиці:

```json
{
  "generated": "2026-12-21T15:35:00+02:00",
  "since": "2026-12-07T00:42:38+02:00",
  "has_log": true,
  "reread_attempts": 96514,
  "tables": [
    {
      "title": "Attempts by jail",
      "note": "An attempt is one failure a jail's filter found in its log. TOTAL covers the whole log.",
      "columns": [ { "name": "JAIL" }, { "name": "1h", "numeric": true } ],
      "rows": [ ["modsecure", "680", "9722", "18348", "89538", "61476", "17231", "5.2"] ]
    }
  ]
}
```

Клітинки — рядки в тому вигляді, як їх видно в терміналі. Коли таблиця порожня, `rows` дорівнює `null`, а поле `empty` пояснює чому.

---

# Analysis

**Українською:** [вгорі](#).

The analysis answers what plain ban statistics cannot: how many attempts there were, whether bans stop the offenders, who comes back again and again, and whether whole subnets are worth banning.

Where to see it:

```bash
sudo gof2b analyze          # in the terminal
sudo gof2b analyze --json   # for scripts
```

- on the interactive screen, the **3 Analysis** tab;
- in the [HTML report](report.md#html-report), the parts after the check-up.

The analysis reads the whole fail2ban log kept on the server, not only the last 48 hours. The first line tells from when:

```
fail2ban analysis as of 2026-12-21 15:35:00
log analysed since 2026-12-07 00:42:38 (14d14h)
```

If fail2ban does not log to a file, only the last two parts are there, repeat offenders and subnets: the list of bans in force is enough for them.

## The note about lines read again

```
NOTE: 96514 attempts logged right after log rotation are left out: old lines read again, see gof2b doctor
```

When a jail also watches the rotated copies of its logs, it reads yesterday's log again at rotation, and fail2ban records thousands of "attempts" within seconds. They are not new attempts, so the analysis leaves them out and says how many. The trouble itself is described by the [setup check-up](doctor.md#jails-read-rotated-copies-of-their-logs).

The bans issued in those minutes stay in the counts: fail2ban did issue them.

## Attempts by jail

```
JAIL          1h   24h    48h  TOTAL  ADDRESSES   BANS  ATTEMPTS PER BAN
modsecure    680  9722  18348  89538      61476  17231               5.2
sshd          17   346    571   4321       1061   1055               4.1
```

An attempt is one hit of a jail's filter: one line of the service's log that the filter took for a failure.

| Column | Meaning |
|---|---|
| `1h`, `24h`, `48h` | attempts in the last hour, day, two days |
| `TOTAL` | attempts in the whole log analysed |
| `ADDRESSES` | how many different addresses made attempts |
| `BANS` | bans in the whole log |
| `ATTEMPTS PER BAN` | attempts per ban, on average |

An `ATTEMPTS PER BAN` close to `maxretry` means that nearly everyone who starts reaches a ban. A much larger value means most addresses make one or two attempts and vanish before the threshold.

## Most attempts, not banned

The ten addresses with the most attempts in the last day that are not banned in that jail now: those keeping just under the threshold, or whose ban is over.

If the same addresses with many attempts keep showing here, the jail's `maxretry` is too high or its `findtime` window too short.

## What bans achieve

```
JAIL         BANS  KEPT TRYING   CAME BACK  NOT SEEN AGAIN
modsecure   17231      3 (<1%)  5269 (31%)     11959 (69%)
sshd         1055       0 (0%)   155 (15%)       900 (85%)
all jails   19002      9 (<1%)  5518 (29%)     13475 (71%)
```

For every ban in the log, gof2b looks at what the address did next and puts the ban into one of three groups.

| Group | What happened | What it means |
|---|---|---|
| `KEPT TRYING` | the address's attempts went on being logged more than a minute into the ban | the ban does not block. Check the ban action: the port, the firewall chain; if the service sits behind a proxy or CDN, the firewall sees the proxy's address, not the offender's |
| `CAME BACK` | the ban ended and the address showed up again | a persistent offender. Longer bans for such ones help (`bantime.increment`) |
| `NOT SEEN AGAIN` | nothing from the address after the ban | either the ban worked, or the address was a one-off that would not have come back anyway |

The first minute after a ban is not counted: requests already on their way still reach the log.

A large share of `NOT SEEN AGAIN` together with a small `ATTEMPTS PER BAN` is a sign that the jail bans one-off addresses, such as a rotating proxy pool. The bans then achieve nothing, while the firewall table grows.

Recent bans naturally fall into `NOT SEEN AGAIN`: the address has not had time to come back.

## Bans in force by number of bans

```
TIMES BANNED   BANS IN FORCE  SHARE
1 (first ban)            840    28%
2                        761    26%
3                        591    20%
4                        266     9%
5 or more                508    17%
```

How many times fail2ban has banned each address that is banned now. Many addresses with 3 bans or more mean the same offenders keep coming back.

The number comes from the fail2ban database. The `unknown` row holds the addresses for which the database did not keep it.

## Most often banned

The ten bans in force with the highest number: the address, the jail, which ban it is, when it was issued, its length and when it ends. With `bantime.increment` on, the length grows with each ban, so the longest terms show here.

## Banned addresses by subnet

```
SUBNET            BANNED  OF 256  JAILS
203.0.113.0/24        75     29%  modsecure
198.51.100.0/24       72     28%  modsecure
```

The `/24` subnets with at least four banned addresses: how many, their share of 256, and in which jails. The 15 largest are shown; the note above the table tells how many such subnets there are in all.

Many banned addresses in one subnet usually mean one operator: a cloud, a hosting company or a proxy pool. Instead of dozens of separate bans, such a subnet can be banned as one entry:

```bash
sudo fail2ban-client set modsecure banip 203.0.113.0/24
```

If the subnet is already banned as a whole in some jail, the `JAILS` column says so: `whole subnet banned in ip-blacklist`.

Only IPv4 addresses are counted.

## JSON output

`gof2b analyze --json` returns the same tables:

```json
{
  "generated": "2026-12-21T15:35:00+02:00",
  "since": "2026-12-07T00:42:38+02:00",
  "has_log": true,
  "reread_attempts": 96514,
  "tables": [
    {
      "title": "Attempts by jail",
      "note": "An attempt is one failure a jail's filter found in its log. TOTAL covers the whole log.",
      "columns": [ { "name": "JAIL" }, { "name": "1h", "numeric": true } ],
      "rows": [ ["modsecure", "680", "9722", "18348", "89538", "61476", "17231", "5.2"] ]
    }
  ]
}
```

The cells are strings, as they look in the terminal. When a table is empty, `rows` is `null` and the `empty` field tells why.

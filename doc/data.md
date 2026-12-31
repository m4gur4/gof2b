# Звідки беруться дані

**English:** [below](#where-the-data-comes-from).

gof2b нічого не зберігає сам. Усе, що він показує, щоразу читається з fail2ban.

| Що | Звідки |
|---|---|
| Список jail-ів | `fail2ban-client status` |
| Чинні бани з часом і тривалістю | `fail2ban-client get <jail> banip --with-time` для кожного jail-а |
| Розбан | `fail2ban-client set <jail> unbanip <ip>` |
| Бан | `fail2ban-client set <jail> banip <ip>` |
| Тривалість бану кожного jail-а | `fail2ban-client get <jail> bantime` |
| Винятки кожного jail-а, які не можна банити | `fail2ban-client get <jail> ignoreip` і `ignoreself` |
| Де саме задано кожен виняток | файли `/etc/fail2ban/jail.conf`, `jail.local`, `jail.d/` — лише читаються |
| Історія банів для статистики та деталей адреси | логи fail2ban, а якщо їх немає — база fail2ban |
| Спроби, розбани, подовження банів, попередження й помилки fail2ban | логи fail2ban |
| Причина бану: рядки логу служби, що його викликали; номер бану | база fail2ban |
| Файли, за якими стежить кожен jail, і його лічильники | `fail2ban-client status <jail>` |
| Події наживо | поточний лог fail2ban, читається з кінця |

На сервері програма лише читає. Змінюють щось лише дві дії, бан і розбан, і обидві виконуються тільки після вашого підтвердження. Базу fail2ban програма відкриває лише для читання.

## Чинні бани

Список чинних банів дає сам запущений fail2ban, тому він точний на момент запиту: враховано й розбани, зроблені вручну, і продовження термінів.

## Історія банів

Історія потрібна для статистики за періодами, графіка за годинами та блоку `Ban history` в деталях адреси.

### Логи — основне джерело

gof2b питає у fail2ban, куди той пише лог (`fail2ban-client get logtarget`, зазвичай `/var/log/fail2ban.log`), і читає:

- сам цей файл;
- його ротовані копії поруч: `fail2ban.log.1`, `fail2ban.log.2.gz` і так далі;
- такі самі файли в підтеках на один рівень нижче — на випадок, коли logrotate складає старі логи в окрему теку (`olddir`).

Файли `.gz` розпаковуються на льоту. Файли `.bz2`, `.xz` і `.zst` програма не читає й попереджає про це.

### Що gof2b розуміє в лозі

| Рядок логу | Як gof2b його називає |
|---|---|
| `[jail] Found 192.0.2.7 - ...` | спроба: фільтр зафіксував порушення |
| `[jail] Ban 192.0.2.7` | бан |
| `[jail] Unban 192.0.2.7` | розбан |
| `[jail] Restore Ban 192.0.2.7` | бан відновлено після перезапуску |
| `[jail] Increase Ban 192.0.2.7 (...)` | рецидивісту подовжено термін |
| `[jail] 192.0.2.7 already banned` | забанена адреса знову дійшла до порога |
| `rollover performed on ...` | fail2ban перевідкрив свій лог після ротації |
| `Detected a log entry ... before the current time` | попередження про рядок із дивним часом |
| будь-який рядок рівня `ERROR` | помилка fail2ban |

Рядки розпізнаються у стандартному форматі логу fail2ban, що починається з дати виду `2026-12-21 01:40:15,545`.

Баном вважається рядок логу виду:

```
2026-12-21 01:40:15,545 fail2ban.actions  [5821]: NOTICE  [sshd] Ban 192.0.2.211
```

Рядки `Restore Ban` (бани, які fail2ban відновлює після перезапуску) та `Increase Ban` (продовження терміну) новими банами не рахуються.

Глибина історії дорівнює тому, скільки ротованих логів зберігає logrotate. Наприклад, 14 щоденних файлів дають два тижні.

Якщо логи лежать у нестандартному місці, вкажіть його:

```bash
sudo gof2b stats --logs /var/log/fail2ban.log
sudo gof2b stats --logs /srv/logs/fail2ban           # тека
sudo gof2b stats --logs "/srv/logs/f2b-*.log,/var/log/fail2ban.log"
```

Для теки беруться файли з назвою, що починається на `fail2ban.log`, у ній самій та в її підтеках першого рівня. Для файлу — він сам і його ротовані копії.

### База — запасне джерело

Якщо fail2ban пише лог не у файл (у syslog чи журнал systemd) або файлів логу не знайдено, історія береться з бази fail2ban, типово `/var/lib/fail2ban/fail2ban.sqlite3`.

База зберігає бани лише протягом часу, заданого параметром `dbpurgeage`. Типове значення — одна доба. Тому статистика за 48 годин із бази неповна, і gof2b про це попереджає:

```
NOTE: the history only goes back to 2026-12-20 15:04:23, longer periods are incomplete
```

Щоб база тримала історію довше, збільште `dbpurgeage` у `/etc/fail2ban/fail2ban.local`:

```ini
[DEFAULT]
dbpurgeage = 7d
```

і перезапустіть fail2ban: `sudo systemctl restart fail2ban`. Довша історія почне накопичуватися з цього моменту.

### Яке джерело зараз використовується

Його показує рядок `source` у статистиці:

```
source: 15 log file(s), /var/log/fail2ban.log ...
source: database /var/lib/fail2ban/fail2ban.sqlite3
```

## Країни (GeoIP)

Якщо на машині є база MaxMind GeoLite2, gof2b показує біля кожної адреси дволітерний код країни (`UA`, `SG`, `CN`): на [екрані](tui.md), у командах `list`, `find`, `stats` і в [HTML-звіті](report.md). Крім того, статистика отримує розділи за країнами: бани кожної країни за періодами та таблицю «jail × країна» ([на екрані](tui.md#вкладка-stats), [у звіті](report.md#країни)). Без бази все працює як звичайно, лише без країн.

Назви країн (`Singapore`, `China`) теж беруться з бази, англійською.

### Де програма шукає базу

Без прапорців gof2b перевіряє ці файли і бере перший знайдений:

```
/usr/share/GeoIP/GeoLite2-Country.mmdb
/var/lib/GeoIP/GeoLite2-Country.mmdb
/usr/local/share/GeoIP/GeoLite2-Country.mmdb
/opt/geoip/GeoLite2-Country.mmdb
```

а потім ті самі теки з `GeoLite2-City.mmdb` — у міській базі країна теж є. Country-база менша й достатня.

| Прапорець | Значення |
|---|---|
| `--geoip PATH` | взяти саме цей файл `.mmdb`. Якщо його немає або він пошкоджений, програма завершується з помилкою |
| `--geoip off` | не показувати країн, навіть якщо база є |

Те саме задає змінна середовища `GOF2B_GEOIP`.

Підійде будь-яка база у форматі `.mmdb` зі структурою GeoLite2, зокрема безкоштовна DB-IP Country Lite. Старий формат `GeoIP.dat` не підтримується.

### Як встановити базу

GeoLite2 безкоштовна, але потрібен акаунт MaxMind:

1. Зареєструйтеся на сайті MaxMind і створіть ліцензійний ключ (License Key).
2. Встановіть утиліту оновлення: `sudo apt install geoipupdate` (Debian, Ubuntu).
3. Впишіть акаунт і ключ у `/etc/GeoIP.conf`:

   ```
   AccountID 123456
   LicenseKey ваш_ключ
   EditionIDs GeoLite2-Country
   ```

4. Завантажте базу: `sudo geoipupdate`. Файл з'явиться в `/var/lib/GeoIP/` або `/usr/share/GeoIP/`, залежно від дистрибутива.

MaxMind оновлює GeoLite2 двічі на тиждень. Пакет `geoipupdate` у Debian і Ubuntu зазвичай сам ставить щотижневе оновлення; якщо ні, додайте в crontab root рядок `0 4 * * 3 /usr/bin/geoipupdate`.

### Як визначається країна

- Береться країна з бази (`country`). Якщо її немає, як буває в anycast-мереж, — країна, де мережу зареєстровано (`registered_country`).
- Для забаненої підмережі, наприклад `198.51.100.0/24`, береться країна її першої адреси.
- Якщо база адреси не знає, замість коду стоїть `-`.

Код країни — це те, до чого база прив'язує адресу, а не місце, де фізично сидить відвідувач. Сервери хмарних провайдерів і проксі отримують країну свого дата-центру, а адреси VPN — країну виходу.

Назву й дату бази видно в рядку `countries` статистики та в заголовку HTML-звіту, наприклад `countries: GeoLite2-Country of 2026-12-16`. Якщо дата давня, база не оновлюється.

Якщо ModSecurity або інший фільтр на сервері блокує за країнами, вкажіть gof2b ту саму базу. Тоді коди країн у gof2b збігатимуться з тими, за якими блокує фільтр.

## Час

Увесь час показано в часовому поясі машини, на якій запущено gof2b. Час у логах fail2ban записано без пояса, і програма вважає його місцевим. На сервері це завжди правильно.

## Робота з копією даних

gof2b може працювати без fail2ban — з файлами, скопійованими із сервера. Це зручно, щоб розібрати ситуацію на своєму комп'ютері або перевірити нову версію програми. Працює й на Windows.

### Що скопіювати

На сервері:

```bash
mkdir -p ~/f2b-copy
sudo cp /var/lib/fail2ban/fail2ban.sqlite3 ~/f2b-copy/
sudo cp /var/log/fail2ban.log* ~/f2b-copy/
sudo chown -R $USER ~/f2b-copy
```

Точний шлях до бази покаже `sudo fail2ban-client get dbfile`. Потім заберіть теку до себе:

```bash
scp -r user@server:f2b-copy .
```

### Як запустити

```bash
gof2b --db f2b-copy/fail2ban.sqlite3 --logs f2b-copy --now "2026-12-21 15:35"
gof2b stats --db f2b-copy/fail2ban.sqlite3 --logs f2b-copy --now "2026-12-21 15:35"
```

| Прапорець | Навіщо |
|---|---|
| `--db PATH` | копія бази. Вмикає режим без сервера: `fail2ban-client` не викликається |
| `--logs PATHS` | копії логів. Без цього прапорця історія береться з бази, тобто лише за останню добу |
| `--now TIME` | момент, коли зроблено копію. Без нього «остання година» рахується від справжнього поточного часу й на старій копії буде порожня |

Щоб не повторювати прапорці, задайте змінні середовища:

```bash
export GOF2B_DB=f2b-copy/fail2ban.sqlite3
export GOF2B_LOGS=f2b-copy
export GOF2B_NOW="2026-12-21 15:35"
gof2b
```

```powershell
# Windows PowerShell
$env:GOF2B_DB = "f2b-copy/fail2ban.sqlite3"
$env:GOF2B_LOGS = "f2b-copy"
$env:GOF2B_NOW = "2026-12-21 15:35"
./gof2b.exe
```

Root-права для роботи з копією не потрібні. На інтерактивному екрані у верхньому рядку буде позначка `offline copy`.

### Обмеження копії

- **Розбан недоступний.** Його виконує лише запущений fail2ban.
- **Список чинних банів може бути трохи неповним.** Він відтворюється з бази, а fail2ban не завжди записує туди продовження терміну вже чинного бану. На перевірених даних бракувало 41 бану з 3005.
- **Часовий пояс.** Якщо ваш комп'ютер в іншому поясі, ніж сервер, час банів із логів буде зсунутий на різницю поясів. Час із бази показується правильно.

---

# Where the data comes from

**Українською:** [вгорі](#).

gof2b keeps nothing of its own. Everything it shows is read from fail2ban each time.

| What | From where |
|---|---|
| The list of jails | `fail2ban-client status` |
| The bans in force, with their time and length | `fail2ban-client get <jail> banip --with-time` for each jail |
| Unbanning | `fail2ban-client set <jail> unbanip <ip>` |
| Banning | `fail2ban-client set <jail> banip <ip>` |
| Each jail's ban length | `fail2ban-client get <jail> bantime` |
| Each jail's exceptions, which must not be banned | `fail2ban-client get <jail> ignoreip` and `ignoreself` |
| Where exactly each exception is set | the files `/etc/fail2ban/jail.conf`, `jail.local`, `jail.d/` — read only |
| The ban history for the statistics and the address details | the fail2ban logs; without them, the fail2ban database |
| Attempts, unbans, longer terms, fail2ban's warnings and errors | the fail2ban logs |
| The reason of a ban: the lines of the service's log that caused it; the ban number | the fail2ban database |
| The files each jail watches, and its counters | `fail2ban-client status <jail>` |
| Live events | the current fail2ban log, read from its end |

On the server the program only reads. Only two actions change anything, banning and unbanning, and both happen only after you confirm them. The program opens the fail2ban database read-only.

## Bans in force

The list of bans in force comes from the running fail2ban itself, so it is exact at the moment it is asked: manual unbans and longer terms are taken into account.

## Ban history

The history is needed for the statistics by period, the hourly chart and the `Ban history` part of the address details.

### The logs: the main source

gof2b asks fail2ban where it writes its log (`fail2ban-client get logtarget`, usually `/var/log/fail2ban.log`) and reads:

- that file;
- its rotated copies next to it: `fail2ban.log.1`, `fail2ban.log.2.gz` and so on;
- the same files in the folders one level down, for when logrotate puts old logs in a folder of their own (`olddir`).

`.gz` files are unpacked on the fly. `.bz2`, `.xz` and `.zst` files are not read, and the program warns about them.

### What gof2b understands in the log

| Log line | What gof2b calls it |
|---|---|
| `[jail] Found 192.0.2.7 - ...` | an attempt: the filter recorded a failure |
| `[jail] Ban 192.0.2.7` | a ban |
| `[jail] Unban 192.0.2.7` | an unban |
| `[jail] Restore Ban 192.0.2.7` | a ban restored after a restart |
| `[jail] Increase Ban 192.0.2.7 (...)` | a repeat offender got a longer term |
| `[jail] 192.0.2.7 already banned` | a banned address reached the threshold again |
| `rollover performed on ...` | fail2ban reopened its log after rotation |
| `Detected a log entry ... before the current time` | a warning about a line with an odd time |
| any line of level `ERROR` | a fail2ban error |

Lines are recognised in the standard fail2ban log format, which starts with a date such as `2026-12-21 01:40:15,545`.

A ban is a log line like this:

```
2026-12-21 01:40:15,545 fail2ban.actions  [5821]: NOTICE  [sshd] Ban 192.0.2.211
```

`Restore Ban` lines (bans fail2ban restores after a restart) and `Increase Ban` lines (longer terms) do not count as new bans.

The history goes back as far as logrotate keeps rotated logs. For instance, 14 daily files give two weeks.

If the logs are somewhere unusual, say where:

```bash
sudo gof2b stats --logs /var/log/fail2ban.log
sudo gof2b stats --logs /srv/logs/fail2ban           # a folder
sudo gof2b stats --logs "/srv/logs/f2b-*.log,/var/log/fail2ban.log"
```

For a folder, the files whose name starts with `fail2ban.log` are taken, in it and in its first-level subfolders. For a file, the file itself and its rotated copies.

### The database: the fallback

If fail2ban logs somewhere other than a file (to syslog or the systemd journal), or no log files are found, the history comes from the fail2ban database, by default `/var/lib/fail2ban/fail2ban.sqlite3`.

The database keeps bans only as long as its `dbpurgeage` setting says. The default is one day. So 48-hour statistics from the database are incomplete, and gof2b warns about it:

```
NOTE: the history only goes back to 2026-12-20 15:04:23, longer periods are incomplete
```

To make the database keep the history longer, raise `dbpurgeage` in `/etc/fail2ban/fail2ban.local`:

```ini
[DEFAULT]
dbpurgeage = 7d
```

and restart fail2ban: `sudo systemctl restart fail2ban`. The longer history builds up from then on.

### Which source is in use

The `source` line of the statistics tells:

```
source: 15 log file(s), /var/log/fail2ban.log ...
source: database /var/lib/fail2ban/fail2ban.sqlite3
```

## Countries (GeoIP)

When the machine has a MaxMind GeoLite2 database, gof2b shows the two-letter country code of every address (`UA`, `SG`, `CN`): on the [screen](tui.md#interactive-screen), in the `list`, `find` and `stats` commands, and in the [HTML report](report.md#html-report). The statistics also get parts by country: the bans of each country by period, and a jail × country table ([on the screen](tui.md#stats-tab), [in the report](report.md#countries)). Without a database everything works as usual, only without countries.

The country names (`Singapore`, `China`) come from the database too, in English.

### Where gof2b looks for the database

Without flags, gof2b checks these files and takes the first it finds:

```
/usr/share/GeoIP/GeoLite2-Country.mmdb
/var/lib/GeoIP/GeoLite2-Country.mmdb
/usr/local/share/GeoIP/GeoLite2-Country.mmdb
/opt/geoip/GeoLite2-Country.mmdb
```

and then the same folders for `GeoLite2-City.mmdb`: the city database has the country too. The Country database is smaller and enough.

| Flag | Meaning |
|---|---|
| `--geoip PATH` | use this very `.mmdb` file. If it is missing or damaged, the program stops with an error |
| `--geoip off` | show no countries, even when there is a database |

The `GOF2B_GEOIP` environment variable sets the same.

Any `.mmdb` database with the GeoLite2 layout will do, including the free DB-IP Country Lite. The old `GeoIP.dat` format is not supported.

### Installing the database

GeoLite2 is free, but needs a MaxMind account:

1. Sign up on the MaxMind site and create a License Key.
2. Install the update tool: `sudo apt install geoipupdate` (Debian, Ubuntu).
3. Put the account and the key in `/etc/GeoIP.conf`:

   ```
   AccountID 123456
   LicenseKey your_key
   EditionIDs GeoLite2-Country
   ```

4. Download the database: `sudo geoipupdate`. The file appears in `/var/lib/GeoIP/` or `/usr/share/GeoIP/`, depending on the distribution.

MaxMind updates GeoLite2 twice a week. The `geoipupdate` package of Debian and Ubuntu usually sets up a weekly update by itself; if not, add `0 4 * * 3 /usr/bin/geoipupdate` to root's crontab.

### How the country is found

- The country from the database (`country`) is taken. When there is none, as with anycast networks, the country where the network is registered (`registered_country`).
- For a banned subnet such as `198.51.100.0/24`, the country of its first address.
- When the database does not know the address, `-` stands for the code.

The country code is what the database ties the address to, not where the visitor physically sits. Servers of cloud providers and proxies get the country of their data centre, and VPN addresses the country of their exit.

The name and date of the database show in the `countries` line of the statistics and in the header of the HTML report, for instance `countries: GeoLite2-Country of 2026-12-16`. An old date means the database is not being updated.

If ModSecurity or another filter on the server blocks by country, point gof2b at the same database. The country codes in gof2b then match the ones the filter blocks by.

## Time

All times are shown in the time zone of the machine gof2b runs on. The fail2ban logs record time without a zone, and the program takes it as local. On the server this is always right.

## Working with a copy of the data

gof2b can work without fail2ban, from files copied off a server. This is handy for looking into something on your own computer, or for trying a new version of the program. It works on Windows too.

### What to copy

On the server:

```bash
mkdir -p ~/f2b-copy
sudo cp /var/lib/fail2ban/fail2ban.sqlite3 ~/f2b-copy/
sudo cp /var/log/fail2ban.log* ~/f2b-copy/
sudo chown -R $USER ~/f2b-copy
```

`sudo fail2ban-client get dbfile` shows the exact path of the database. Then fetch the folder:

```bash
scp -r user@server:f2b-copy .
```

### How to run

```bash
gof2b --db f2b-copy/fail2ban.sqlite3 --logs f2b-copy --now "2026-12-21 15:35"
gof2b stats --db f2b-copy/fail2ban.sqlite3 --logs f2b-copy --now "2026-12-21 15:35"
```

| Flag | Why |
|---|---|
| `--db PATH` | the copy of the database. Turns on the mode without a server: `fail2ban-client` is not called |
| `--logs PATHS` | the copies of the logs. Without this flag the history comes from the database, that is from the last day only |
| `--now TIME` | the moment the copy was made. Without it the "last hour" counts from the real current time and is empty for an old copy |

To avoid repeating the flags, set environment variables:

```bash
export GOF2B_DB=f2b-copy/fail2ban.sqlite3
export GOF2B_LOGS=f2b-copy
export GOF2B_NOW="2026-12-21 15:35"
gof2b
```

```powershell
# Windows PowerShell
$env:GOF2B_DB = "f2b-copy/fail2ban.sqlite3"
$env:GOF2B_LOGS = "f2b-copy"
$env:GOF2B_NOW = "2026-12-21 15:35"
./gof2b.exe
```

Working from a copy needs no root rights. On the interactive screen the top line shows `offline copy`.

### Limits of a copy

- **No unbanning.** Only a running fail2ban can unban.
- **The list of bans in force may lack a few.** It is rebuilt from the database, and fail2ban does not always record there the longer terms of bans already in force. In the data tested, 41 bans of 3005 were missing.
- **Time zone.** If your computer is in another time zone than the server, the times of bans from the logs are shifted by the difference. Times from the database show correctly.

# Проблеми та рішення

**English:** [below](#troubleshooting).

Повідомлення програми починаються з `gof2b:`. Нижче — що вони означають.

## Програма не запускається

### `fail2ban-client not found in PATH`

На цій машині немає fail2ban або `fail2ban-client` лежить поза `PATH`.

- Запускайте gof2b на сервері, де працює fail2ban.
- Якщо fail2ban є, вкажіть шлях: `sudo gof2b --client /usr/local/bin/fail2ban-client`.
- Щоб працювати без сервера, використайте [копію даних](data.md#робота-з-копією-даних): `gof2b --db fail2ban.sqlite3`.

### `Permission denied ... (fail2ban needs root: run with sudo)`

fail2ban відповідає лише root. Запустіть через `sudo`.

### `sudo: gof2b: command not found`

`sudo` не шукає програми в поточній теці. Запустіть `sudo ./gof2b` або встановіть програму в `/usr/local/bin`, як описано у [Встановленні](install.md#встановлення).

### `Failed to access socket path ... Is fail2ban running?`

fail2ban не запущений. Перевірте: `sudo systemctl status fail2ban`.

### `database: ... no such file or directory`

Шлях у `--db` або в змінній `GOF2B_DB` хибний. Якщо ви не збиралися працювати з копією, перевірте, чи не лишилася змінна в середовищі: `echo $GOF2B_DB`; прибрати — `unset GOF2B_DB`.

## Дані виглядають не так

### `NOTE: the history only goes back to ...`

Історія банів коротша за найдовший період статистики, тому числа за 24 чи 48 годин неповні. Зазвичай це означає, що історія береться з бази, яка тримає одну добу. Рішення: дати програмі логи через `--logs` або збільшити `dbpurgeage`. Докладно — в розділі [Історія банів](data.md#історія-банів).

### `warning: no log files found in ...: taking the history from the database`

За шляхом із `--logs` немає файлів логу. Для теки програма шукає файли, назва яких починається на `fail2ban.log`. Якщо ваші логи названі інакше, вкажіть шаблон: `--logs "/path/f2b-*.log"`.

### `warning: ...: unsupported compression`

Ротовані логи стиснуто у форматі, який програма не читає (`.bz2`, `.xz`, `.zst`). Ці файли пропущено, тож історія коротша. Читаються нестиснуті файли та `.gz`.

### Статистика за останню годину порожня при роботі з копією

Без `--now` програма рахує періоди від справжнього поточного часу, а копія зроблена раніше. Вкажіть момент копіювання: `--now "2026-12-21 15:35"`.

### Час банів зсунутий на кілька годин

Таке буває лише з копією даних на машині в іншому часовому поясі, ніж сервер: час у логах fail2ban записано без пояса. На Linux і macOS можна тимчасово задати пояс сервера: `TZ=Europe/Kyiv gof2b ...`. На Windows програма бере пояс лише із системних налаштувань.

### Адреса є у fail2ban, а в `find` — «is not banned»

Перевірте, чи не забанена вона підмережею: `find` показує це окремим блоком `is inside ... banned subnet(s)`. Якщо працюєте з копією даних, зважте на її [обмеження](data.md#обмеження-копії).

### У статистиці банів менше, ніж «Total banned» у `fail2ban-client status`

`Total banned` рахує бани від останнього запуску fail2ban, а статистика gof2b — за фіксовані періоди до 48 годин. Крім того, gof2b не рахує бани, відновлені після перезапуску.

### Немає стовпця з країною

Програма не знайшла базу GeoLite2 у [стандартних місцях](data.md#де-програма-шукає-базу). Перевірте, де лежить файл: `ls /usr/share/GeoIP /var/lib/GeoIP`, і вкажіть його: `--geoip /шлях/GeoLite2-Country.mmdb`. Перевірте також, чи не стоїть `GOF2B_GEOIP=off` у середовищі.

### `geoip database ...: ...`

Файл із `--geoip` або `GOF2B_GEOIP` не знайдено, або це не база `.mmdb`. Старий формат `GeoIP.dat` не підтримується.

### Країна адреси здається неправильною

Подивіться дату бази в рядку `countries` статистики: давня дата означає, що `geoipupdate` не запускається. Навіть свіжа база показує країну, до якої прив'язана мережа: сервери хмар, проксі й VPN отримують країну свого дата-центру або виходу. Див. [Як визначається країна](data.md#як-визначається-країна).

### На вкладці Live нічого не з'являється

Якщо вгорі вкладки написано `fail2ban does not write a log file gof2b can follow`, fail2ban пише лог у syslog чи журнал systemd, а не у файл. Якщо ж стоїть `following /var/log/fail2ban.log`, а подій немає — нових подій просто ще не було; перевірте, чи не сховано спроби клавішею `a`.

### У деталях адреси немає блоку «Why ... banned it»

Причину бану fail2ban зберігає у своїй базі. Блоку не буде, якщо база вимкнена (`dbfile = None`), якщо запис уже видалено за віком (`dbpurgeage`) або якщо адресу ніколи не банили. З fail2ban до версії 0.11 немає й номера бану `BAN#`.

### Аналіз показує `NOTE: ... attempts ... are left out`

Частину спроб відкинуто, бо це старі рядки логу, перечитані jail-ом під час ротації. Це ознака помилки в налаштуваннях; що з нею робити, каже `gof2b doctor` — див. [Jail-и читають ротовані копії логів](doctor.md#jail-и-читають-ротовані-копії-логів).

### `gof2b doctor` завершується з кодом 3

Це не збій: так перевірка повідомляє, що знайшла проблеми чи попередження. Див. [Код завершення](doctor.md#код-завершення).

## Розбан

### `nothing to unban`

Адреса зараз ніде не забанена — можливо, бан уже закінчився.

### `... itself is not banned; to lift a subnet ban, unban the subnet`

Адресу блокує бан цілої підмережі. Розбанити можна лише підмережу цілком: `sudo gof2b unban 192.0.2.0/24`. Майте на увазі, що якщо підмережа прописана в постійному списку fail2ban, після перезапуску її буде забанено знову.

### `offline mode (--db): unbanning needs the live fail2ban server`

Ви працюєте з копією даних. Розбан виконується лише на сервері.

### Після розбану адресу одразу забанено знову

fail2ban банить повторно, якщо з адреси й далі йдуть запити, що підпадають під фільтр. Щоб адресу не банило зовсім, додайте її до `ignoreip` у налаштуваннях fail2ban.

## Екран

### Замість графіка — знаки питання або «кракозябри»

Термінал не в UTF-8. Перевірте `echo $LANG` — там має бути щось на зразок `en_US.UTF-8`. Команда `gof2b stats` малює графік звичайним символом `#` і працює всюди.

### Після аварійного завершення термінал поводиться дивно

Виконайте `reset`.

### Екран оновлюється повільно або помітно навантажує сервер

Кожне оновлення викликає `fail2ban-client` по разу на jail і перечитує логи за 48 годин. Збільште інтервал: `sudo gof2b --refresh 300`, або вимкніть автооновлення: `--refresh 0` і оновлюйте клавішею `r`.

### Не видно всієї статистики

У терміналі, вужчому за 120 колонок, панелі статистики стоять одна під одною й не вміщаються цілком. `Tab` переводить курсор на іншу панель, стрілки її прокручують. Або розширте вікно термінала.

---

# Troubleshooting

**Українською:** [вгорі](#).

The program's messages start with `gof2b:`. Here is what they mean.

## The program does not start

### `fail2ban-client not found in PATH`

This machine has no fail2ban, or `fail2ban-client` is outside `PATH`.

- Run gof2b on the server where fail2ban runs.
- If fail2ban is there, give the path: `sudo gof2b --client /usr/local/bin/fail2ban-client`.
- To work without the server, use a [copy of the data](data.md#working-with-a-copy-of-the-data): `gof2b --db fail2ban.sqlite3`.

### `Permission denied ... (fail2ban needs root: run with sudo)`

fail2ban answers only to root. Run with `sudo`.

### `sudo: gof2b: command not found`

`sudo` does not look for programs in the current folder. Run `sudo ./gof2b`, or install the program in `/usr/local/bin` as described under [Installation](install.md#installation).

### `Failed to access socket path ... Is fail2ban running?`

fail2ban is not running. Check: `sudo systemctl status fail2ban`.

### `database: ... no such file or directory`

The path in `--db` or in the `GOF2B_DB` variable is wrong. If you did not mean to work from a copy, check whether the variable is left in the environment: `echo $GOF2B_DB`; to remove it, `unset GOF2B_DB`.

## The data looks wrong

### `NOTE: the history only goes back to ...`

The ban history is shorter than the longest period of the statistics, so the figures for 24 or 48 hours are incomplete. Usually the history then comes from the database, which keeps one day. Remedy: give the program the logs with `--logs`, or raise `dbpurgeage`. In detail: [Ban history](data.md#ban-history).

### `warning: no log files found in ...: taking the history from the database`

There are no log files at the path given with `--logs`. In a folder the program looks for files whose name starts with `fail2ban.log`. If your logs are named otherwise, give a pattern: `--logs "/path/f2b-*.log"`.

### `warning: ...: unsupported compression`

The rotated logs are compressed in a format the program does not read (`.bz2`, `.xz`, `.zst`). Those files are skipped, so the history is shorter. Plain files and `.gz` are read.

### The statistics of the last hour are empty when working from a copy

Without `--now` the program counts the periods from the real current time, while the copy was made earlier. Give the moment of copying: `--now "2026-12-21 15:35"`.

### The times of bans are off by some hours

This happens only with a copy of the data on a machine in another time zone than the server: the fail2ban logs record time without a zone. On Linux and macOS you can set the server's zone for a run: `TZ=Europe/Kyiv gof2b ...`. On Windows the program takes the zone only from the system settings.

### fail2ban has the address, but `find` says "is not banned"

Check whether it is banned through a subnet: `find` shows that in a separate `is inside ... banned subnet(s)` part. When working from a copy of the data, mind its [limits](data.md#limits-of-a-copy).

### The statistics have fewer bans than "Total banned" of `fail2ban-client status`

`Total banned` counts bans since fail2ban last started, while gof2b's statistics cover fixed periods of up to 48 hours. Besides, gof2b does not count bans restored after a restart.

### There is no country column

The program did not find a GeoLite2 database in the [usual places](data.md#where-gof2b-looks-for-the-database). Check where the file is: `ls /usr/share/GeoIP /var/lib/GeoIP`, and give it: `--geoip /path/GeoLite2-Country.mmdb`. Check too that `GOF2B_GEOIP=off` is not set in the environment.

### `geoip database ...: ...`

The file given with `--geoip` or `GOF2B_GEOIP` was not found, or it is not an `.mmdb` database. The old `GeoIP.dat` format is not supported.

### The country of an address looks wrong

Look at the date of the database in the `countries` line of the statistics: an old date means `geoipupdate` does not run. Even a fresh database shows the country the network is tied to: servers of clouds, proxies and VPNs get the country of their data centre or exit. See [How the country is found](data.md#how-the-country-is-found).

### Nothing appears on the Live tab

If the top of the tab says `fail2ban does not write a log file gof2b can follow`, fail2ban logs to syslog or the systemd journal, not to a file. If it says `following /var/log/fail2ban.log` but there are no events, there simply have been none yet; check that the attempts are not hidden with the `a` key.

### The address details have no "Why ... banned it" part

fail2ban keeps the reason of a ban in its database. The part is missing when the database is off (`dbfile = None`), when the record was already purged for its age (`dbpurgeage`), or when the address was never banned. With fail2ban before 0.11 there is no `BAN#` ban number either.

### The analysis shows `NOTE: ... attempts ... are left out`

Some attempts were left out because they are old log lines that a jail read again at rotation. It is a sign of a setup mistake; `gof2b doctor` tells what to do about it. See [Jails read rotated copies of their logs](doctor.md#jails-read-rotated-copies-of-their-logs).

### `gof2b doctor` exits with status 3

That is not a failure: this is how the check-up reports that it found problems or warnings. See [Exit status](doctor.md#exit-status).

## Unbanning troubles

### `nothing to unban`

The address is not banned anywhere now; its ban may have ended.

### `... itself is not banned; to lift a subnet ban, unban the subnet`

The address is blocked by the ban of a whole subnet. Only the whole subnet can be unbanned: `sudo gof2b unban 192.0.2.0/24`. Mind that if the subnet is in a permanent list of fail2ban, it is banned again after a restart.

### `offline mode (--db): unbanning needs the live fail2ban server`

You are working from a copy of the data. Unbanning happens only on the server.

### The address is banned again right after the unban

fail2ban bans again when the address keeps sending requests that match the filter. To keep an address from being banned at all, add it to `ignoreip` in the fail2ban settings.

## The screen

### Question marks or garbage instead of the chart

The terminal does not use UTF-8. Check `echo $LANG`: it should be something like `en_US.UTF-8`. The `gof2b stats` command draws its chart with a plain `#` and works everywhere.

### The terminal behaves strangely after a crash

Run `reset`.

### The screen refreshes slowly or loads the server

Each refresh calls `fail2ban-client` once per jail and reads the logs of 48 hours. Raise the interval: `sudo gof2b --refresh 300`, or turn the automatic refresh off with `--refresh 0` and refresh with the `r` key.

### Not all the statistics are visible

In a terminal narrower than 120 columns the statistics panels stand one above the other and do not fit whole. `Tab` moves to the other panel, the arrows scroll it. Or widen the terminal window.

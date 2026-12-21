# Перевірка налаштувань (doctor)

`gof2b doctor` шукає типові проблеми в роботі fail2ban: помилки налаштування, через які бани видаються не так, як ви задумали, і ознаки того, що бани не діють. Він нічого не змінює — лише читає й повідомляє.

```bash
sudo gof2b doctor          # у терміналі
sudo gof2b doctor --json   # для скриптів
```

- на інтерактивному екрані — вкладка **5 Doctor**; перевірка запускається сама під час старту, і якщо щось знайдено, назва вкладки стає `Doctor 2!`, де число — кількість проблем і попереджень;
- в [HTML-звіті](report.md) — розділ `Check-up`, а вгорі сторінки жовта смуга, якщо є проблеми.

## Як читати результат

```
fail2ban check-up as of 2026-12-21 15:35:00: 2 problem(s), 1 warning(s)

PROBLEM  Jails read rotated copies of their logs
         modsecure: 14 of its 28 log files are rotated copies, e.g. /var/log/apache2/old/site_error.log.1
         What to do: Leave only the current logs in the logpath of these jails, then reload each: fail2ban-client reload <jail>.

OK       No errors in the fail2ban log
```

Кожна перевірка дає один запис: рівень, назву, подробиці й рядок `What to do` з порадою. Записи впорядковано від найсерйознішого.

| Рівень | Значення |
|---|---|
| `PROBLEM` | fail2ban робить не те, чого ви хочете; варто виправити |
| `WARNING` | підозріло; варто подивитися |
| `INFO` | корисно знати, дій не вимагає |
| `OK` | перевірено, усе гаразд |

## Код завершення

| Код | Значення |
|---|---|
| `0` | проблем і попереджень немає |
| `3` | знайдено хоча б одну проблему або попередження |
| `1` | перевірку не вдалося виконати |

Це дає змогу запускати перевірку з cron чи системи моніторингу:

```bash
gof2b doctor > /dev/null || echo "fail2ban потребує уваги" | mail -s "gof2b doctor" admin@example.com
```

## Що перевіряється

### Jail-и читають ротовані копії логів

`PROBLEM  Jails read rotated copies of their logs`

У списку файлів jail-а є ротовані копії: `error.log.1`, `error.log.2.gz`, `error.log-20261220`.

Чому це погано. Коли logrotate перейменовує `error.log` на `error.log.1`, для jail-а це файл із новим вмістом, і він читає його з початку — цілу добу старих рядків. fail2ban вважає їх свіжими. Наслідки:

- кожне порушення рахується двічі: раз наживо і раз під час ротації, тож поріг `maxretry` фактично вдвічі нижчий;
- бани приходять із запізненням на години;
- при ввімкненому `bantime.increment` росте лічильник повторних порушень, і терміни подовжуються без нових порушень.

Що робити. Залишити в `logpath` цих jail-ів лише поточні логи й перезавантажити кожен:

```bash
sudo fail2ban-client reload modsecure
```

Список файлів jail-а показує `sudo fail2ban-client status <jail>`.

### Сплески старих рядків після ротації

`PROBLEM` або `WARNING  Bursts of old log lines right after log rotation`

Той самий збій, видимий у лозі fail2ban: одразу після ротації jail записує сотні чи тисячі спроб за секунди. Запис показує, на скількох днях це сталося, скільки рядків перечитано і яка частка банів jail-а видана в ці хвилини:

```
modsecure: on 15 day(s), 86435 old log lines read again, 5720 of the jail's 17231 bans (33%) issued in those minutes
```

Наприкінці кожного рядка стоїть дата останнього сплеску: `the last on 2026-12-21 00:31`.

Сплески записані в лозі fail2ban і лишаються там, доки лог не ротується геть, тобто й після того, як причину усунуто. Тому перевірка розрізняє три стани:

| Що видно | Значення |
|---|---|
| `PROBLEM`, порада `The cause is the finding above` | jail і зараз читає ротовані копії; проблема триває. Одиничний сплеск дає `WARNING` |
| `WARNING`, порада `No jail has a rotated log in its file list now...` | ротованих копій у списках файлів уже немає, але від останнього сплеску ще не було жодної ротації. Якщо ви щойно виправили `logpath`, це минуле: найближча ротація без сплеску це підтвердить. Якщо нічого не міняли, шукайте, що переписує логи служби під час ротації |
| `INFO  Bursts of old log lines after log rotation have stopped` | після останнього сплеску пройшла щонайменше одна ротація без нього: `none at the 3 rotation(s) since`. Робити нічого не треба |

Запис зникне зовсім, коли з диска ротуються ті файли логу fail2ban, де сплески записані.

### Записи логу з дивним часом

`WARNING  fail2ban met log entries dated far from the current time`

fail2ban сам попереджає у своєму лозі, що зустрів рядок із часом, далеким від поточного, і вирішив вважати його свіжим. Для кожного jail-а видно кількість попереджень і наскільки старими були рядки.

Звичні причини:

- jail перечитує ротовані логи (два пункти вище) — рядки старі на добу;
- служба пише лог в іншому часовому поясі, ніж сервер — різниця кратна годині;
- служба пише лог із затримкою — різниця в хвилини.

### Помилки в лозі fail2ban

`PROBLEM` або `WARNING  fail2ban logged N error(s)`

Показано останні помилки. `Failed to execute ban` означає, що команда файрвола не виконалася і адресу не заблоковано; це рівень `PROBLEM`. Інші помилки — `WARNING`.

### Забанені адреси й далі порушують

`WARNING  Banned addresses keep producing failures`

Адреса вже забанена, але знову набрала порушень до порога (у лозі fail2ban це рядки `already banned`). Якщо таких випадків у jail-і двадцять і більше, бан, схоже, не блокує:

- дія бану закриває не той порт чи ланцюжок;
- сервіс стоїть за проксі або CDN, і файрвол бачить адресу проксі, а порушника — ні.

Випадки, що припали на сплески після ротації, не рахуються.

### Jail-и без жодного спрацювання

`INFO  N jail(s) saw no failures at all`

Jail ані разу не зафіксував порушення. Або таких атак справді немає, або фільтр не відповідає формату логу. Перевірити фільтр:

```bash
fail2ban-regex /var/log/apache2/error.log /etc/fail2ban/filter.d/apache-badbots.conf
```

### База забуває бани раніше, ніж вони закінчуються

`INFO  The fail2ban database keeps bans for less time than the longest ban lasts`

Параметр `dbpurgeage` менший за тривалість найдовшого чинного бану. На gof2b це не впливає, бо історію він бере з логів. Як збільшити — у розділі [База — запасне джерело](data.md#база--запасне-джерело).

### Лог fail2ban

- `OK  The fail2ban log is readable` — скільки файлів і за який час є історія.
- `WARNING  No fail2ban log to read` — fail2ban пише не у файл. Тоді gof2b знає лише бани з бази: без спроб, розбанів і попереджень.
- `WARNING  Some rotated fail2ban logs cannot be read` — ротовані логи стиснуто не gzip-ом; історія коротша.

### Стара база країн

`INFO  The GeoIP database is old`

Базі GeoLite2 понад 45 днів. Адреси переходять між країнами та власниками, тож оновіть її: `sudo geoipupdate`.

## Робота з копією даних

З [копією даних](data.md#робота-з-копією-даних) перевірка теж працює, але список файлів jail-ів береться з бази fail2ban, а лічильники спрацювань невідомі. Перевірки, що читають лог, працюють повністю.

## JSON

```json
[
  {
    "level": "PROBLEM",
    "title": "Jails read rotated copies of their logs",
    "detail": [ "modsecure: 14 of its 28 log files are rotated copies, e.g. /var/log/apache2/old/site_error.log.1" ],
    "fix": "Leave only the current logs in the logpath of these jails, then reload each: fail2ban-client reload <jail>."
  }
]
```

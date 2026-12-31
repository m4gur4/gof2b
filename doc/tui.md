# Інтерактивний екран

**English:** [below](#interactive-screen).

Запускається командою `gof2b` без аргументів або `gof2b tui`:

```bash
sudo gof2b
sudo gof2b --refresh 30     # оновлювати дані кожні 30 секунд
sudo gof2b --refresh 0      # не оновлювати автоматично
```

Без прапорця дані оновлюються раз на 60 секунд. Оновити негайно — клавіша `r`.

## Будова екрана

```
 gof2b  1 Bans  2 Stats  3 Analysis  4 Live  5 Doctor 2!  | 4 bans in 2 jails | updated 15:35:00 | refresh 60s
┌─────── Jails ──────┐┌──────────────── Banned IPs: 4 | sort: newest first ─────────────────┐
│ All jails        4 ││ BANNED AT             JAIL         IP            BAN#  EXPIRES      │
│ apache-auth      2 ││ 2026-12-21 15:30:00   sshd         203.0.113.5   2     in 55m00s    │
│ empty-jail       0 ││ 2026-12-21 15:29:00   apache-auth  203.0.113.5   1     in 54m00s    │
│ sshd             2 ││ 2026-12-21 12:35:00   sshd         198.51.100.7  1     in 21h00m    │
│                    ││ 2026-11-21 15:35:00   apache-auth  192.0.2.0/24  1     permanent    │
└────────────────────┘└─────────────────────────────────────────────────────────────────────┘
 Enter details  u unban  b ban  f find IP  / filter  s sort  Tab <- -> jails  r reload  ? help  q quit
```

Верхній і нижній рядки стоять на синій смузі, щоб не зливатися зі вмістом за будь-якої кольорової схеми термінала. Зліва вгорі на зеленому тлі — назва `gof2b`, активна вкладка виділена золотим, клавіші в підказках — золоті.

- **Верхній рядок.** П'ять вкладок, загальна кількість банів і jail-ів, де вони є, час останнього оновлення та режим: `refresh 60s` або `offline copy`, якщо програма працює з [копією даних](data.md#робота-з-копією-даних). Червоний значок `2!` біля `Doctor` означає, що [перевірка налаштувань](doctor.md) знайшла дві проблеми чи попередження.
- **Нижній рядок.** Підказка по клавішах для поточного вікна. Тут само з'являються повідомлення: на зеленому тлі — про успішний розбан, на червоному — про помилки. Повідомлення зникає після наступного натискання клавіші.

| Вкладка | Клавіша | Що там |
|---|---|---|
| Bans | `1` | хто забанений зараз |
| Stats | `2` | бани за періодами, годинами, країнами |
| Analysis | `3` | спроби, що дають бани, рецидивісти, підмережі |
| Live | `4` | бани і спроби в момент появи |
| Doctor | `5` | перевірка налаштувань fail2ban |

З будь-якої вкладки клавіша `f` відкриває [пошук адреси](#пошук-адреси), а `b` — [бан адреси чи діапазону](#бан-адреси-чи-діапазону).

## Вкладка Bans

Ліворуч список jail-ів з кількістю забанених адрес у кожному. Праворуч таблиця банів.

| Стовпець | Що показує |
|---|---|
| `BANNED AT` | коли адресу забанено |
| `JAIL` | jail, який її забанив |
| `IP` | адреса або підмережа, наприклад `192.0.2.0/24` |
| `CC` | код країни адреси; `-`, якщо база її не знає. Стовпець є лише тоді, коли знайдено [базу GeoLite2](data.md#країни-geoip) |
| `BAN#` | котрий це бан адреси в цьому jail-і; від третього виділено червоним. Стовпець є, коли база fail2ban зберігає лічильник (fail2ban 0.11 і новіші) |
| `EXPIRES` | скільки ще триватиме бан: `in 5h12m`, `in 2d03h`; `permanent` для безстрокового; `-`, якщо невідомо |

Одна адреса, забанена в кількох jail-ах, займає кілька рядків — по одному на jail.

Якщо показувати нічого, у таблиці один сірий рядок із поясненням: `Nothing is banned.`, `Nothing is banned in <jail>.` або `No bans match the filter.`

У заголовку таблиці видно, скільки рядків показано, порядок сортування та активний фільтр: `Banned IPs: 3 of 2966 | sort: newest first | filter: 203.0.113`.

### Вибір jail-а

Стрілки `↑` `↓` рухають ту панель, яка зараз активна. На старті активна таблиця. Активну панель видно за жовтою рамкою та заголовком і за інверсним виділенням; у неактивній вибраний рядок лише підкреслено.

`←` або `Tab` переводить курсор у список jail-ів. Стрілками виберіть jail — таблиця одразу покаже лише його бани. Рядок `All jails` повертає всі. `Enter`, `→` або ще раз `Tab` повертає курсор у таблицю.

### Фільтр

Натисніть `/` і почніть набирати: таблиця звужується під час набору. Шукається частина адреси або назви jail-а, регістр не має значення. Коли показуються країни, фільтр знаходить і код країни, але лише повністю: `sg` покаже адреси з Сінгапуру.

- `Enter` — залишити фільтр і повернутися в таблицю.
- `Esc` під час набору — скасувати фільтр.
- `Esc` у таблиці — прибрати залишений фільтр.

Фільтр і вибраний jail діють разом. Фільтр шукає лише серед забанених; щоб дізнатися про будь-яку адресу, є [пошук](#пошук-адреси).

### Сортування

Клавіша `s` перемикає порядок по колу:

1. `newest first` — найновіші бани вгорі (так на початку);
2. `oldest first` — найстаріші вгорі;
3. `expires soonest` — ті, що закінчуються першими; безстрокові в кінці;
4. `IP` — за адресою, чисельно: `9.0.0.1` раніше за `10.0.0.1`;
5. `jail` — за назвою jail-а, всередині jail-а найновіші вгорі;
6. `country` — за кодом країни, невідомі в кінці. Лише коли показуються країни;
7. `most banned` — за номером бану, найчастіші порушники вгорі. Лише коли є стовпець `BAN#`.

## Пошук адреси

Клавіша `f` на будь-якій вкладці. Внизу з'являється рядок `find IP:` — введіть адресу або підмережу й натисніть `Enter`. Адресу можна шукати будь-яку: забанену зараз, забанену колись або таку, що лише робила спроби.

Відкривається те саме вікно, що й по `Enter` на рядку таблиці, — [деталі адреси](#деталі-адреси): де й коли забанена, чому, що про неї є в лозі. Там же клавіша `u` розбанює її.

- `Esc` під час набору — скасувати.
- Якщо введено не адресу, внизу з'явиться червоне `... is not an IP address or subnet`.
- `Esc` у вікні деталей повертає на ту вкладку, з якої шукали.
- `f` у вікні деталей шукає наступну адресу.

## Деталі адреси

`Enter` на рядку таблиці або пошук клавішею `f` відкриває все, що відомо про адресу:

```
╔══════════════════════════════════ 203.0.113.5 ═══════════════════════════════════╗
║ 203.0.113.5 (SG, Singapore) is banned in 1 jail(s):                              ║
║                                                                                  ║
║ BANNED AT            JAIL       IP           CC  BAN#  EXPIRES                   ║
║ 2026-12-21 00:31:43  modsecure  203.0.113.5  SG  2     in 1d08h                  ║
║                                                                                  ║
║ Why modsecure banned it on 2026-12-21 00:31:43 (ban #2, for 2d00h, 3 failures):  ║
║                                                                                  ║
║   [Sun Dec 20 10:04:34 2026] [security2:error] [client 203.0.113.5:61370] Mod... ║
║   [Sun Dec 20 10:04:38 2026] [security2:error] [client 203.0.113.5:37743] Mod... ║
║                                                                                  ║
║ In the fail2ban log since 2026-12-07 00:42: 4 attempt(s), 1 ban(s),              ║
║ first seen 2026-12-20 10:04:34, last seen 2026-12-21 00:31:42                    ║
║                                                                                  ║
║ TIME                 JAIL       EVENT                                            ║
║ 2026-12-21 00:31:42  modsecure  BAN                                              ║
║ 2026-12-21 00:31:42  modsecure  attempt                                          ║
║ 2026-12-20 10:04:38  modsecure  attempt                                          ║
║                                                                                  ║
║ 37 other banned address(es) in 203.0.113.0/24:                                   ║
║ 203.0.113.2  203.0.113.9  203.0.113.14 ... and 29 more                           ║
╚══════════════════════════════════════════════════════════════════════════════════╝
```

Розділи зверху вниз:

- **is banned in** — jail-и, де адреса забанена зараз, з часом бану, номером бану й залишком терміну. Якщо є база країн, біля адреси стоять код і назва країни. Для незабаненої адреси тут `is not banned in any jail`.
- **is inside banned subnet(s)** — з'являється, якщо адреса потрапляє в забанену підмережу.
- **Why ... banned it** — причина: рядки логу служби, через які спрацював бан, окремо для кожного jail-а. У заголовку — котрий це бан, на скільки і скільки порушень зараховано. Ці рядки fail2ban зберігає у своїй базі; показується останній бан у кожному jail-і, навіть якщо він уже закінчився. Довгі рядки переносяться по ширині вікна, продовження зсунуте вправо, щоб кожен рядок логу читався окремим блоком; якщо змінити розмір вікна, текст переноситься заново. Рядки, довші за 1000 символів, обрізано, показано до 10 рядків; повністю їх віддає `gof2b find <ip> --json`.
- **In the fail2ban log** — підсумок і стрічка подій з логу fail2ban, найновіші вгорі, до 30 подій:

  | Подія | Значення |
  |---|---|
  | `attempt` | фільтр зафіксував порушення |
  | `BAN` | адресу забанено |
  | `unban` | бан закінчився або його знято |
  | `ban extended` | рецидивісту подовжено термін |
  | `ban restored` | бан відновлено після перезапуску fail2ban |
  | `attempt while banned` | забанена адреса знову набрала порушень до порога |

  Якщо fail2ban не пише лог у файл, замість стрічки буде список банів `Ban history`.
- **other banned address(es) in** — скільки ще адрес тієї самої підмережі `/24` зараз забанено, з першими вісьмома. Багато сусідів означає одного оператора; див. [підмережі в аналізі](analysis.md#banned-addresses-by-subnet--забанені-адреси-за-підмережами).

Стрілки прокручують текст. Сторінкою вбік, `←` `→`, доводиться гортати хіба що широкі таблиці у вузькому терміналі: текст переноситься сам. `u` — розбанити цю адресу, `b` — забанити її. `f` — шукати іншу. `Esc`, `Backspace` або `q` — назад.

## Бан адреси чи діапазону

Клавіша `b` на будь-якій вкладці. Внизу з'являється рядок `ban IP, subnet or range:` — введіть, що забанити, і натисніть `Enter`. У вікні деталей адреси `b` одразу підставляє цю адресу: зручно знайти адресу клавішею `f`, подивитися, що вона робила, і тут же її забанити.

Можна ввести:

| Що | Приклад |
|---|---|
| одну адресу | `203.0.113.7`, `2001:db8::1` |
| підмережу | `203.0.113.0/24` |
| діапазон | `203.0.113.10-203.0.113.40` |

Діапазон fail2ban сам не приймає, тож програма розбиває його на найменший набір підмереж, що покриває рівно його, і банить кожну. Якщо таких підмереж виходить понад 32, програма просить увести одну підмережу й підказує, яку саме. Підмережу, записану з ненульовими бітами адреси (`203.0.113.77/24`), програма вирівнює (`203.0.113.0/24`) і попереджає про це.

Далі відкривається вікно з усім, що відомо про ціль, і списком jail-ів:

```
╔═════════════════════════════════════ Ban ══════════════════════════════════════╗
║                                                                                ║
║  203.0.113.100-203.0.113.200: 101 addresses, banned as 6 subnets:              ║
║    203.0.113.100/30 203.0.113.104/29 203.0.113.112/28 203.0.113.128/26 ...     ║
║  Countries: RU Russia 63%, CN China 28%, unknown 9%                            ║
║  In the fail2ban log: 1 attempt(s), 0 ban(s), last seen 2026-12-30 11:00:00    ║
║                                                                                ║
║  Ban it in which jail?                                                         ║
║   blacklist   bans for ever, 0 banned now                                      ║
║   sshd        bans for 1d00h, 1 banned now                                     ║
║   web         bans for 10m00s, 0 banned now                                    ║
║                                                                                ║
║  Up Down choose  Enter ban in this jail  Esc cancel                            ║
╚════════════════════════════════════════════════════════════════════════════════╝
```

- **Країна.** Для однієї адреси — її країна. Для підмережі чи діапазону — частки країн: які частини адрес належать якій країні за базою. `unknown` — адреси, яких база не знає. Без [бази країн](data.md#країни-geoip) рядка немає.
- **Already banned** — ціль уже забанена в цьому jail-і; такий jail у списку не пропонується.
- **Inside a banned subnet** — ціль лежить у підмережі, яку вже забанено.
- **Banned now inside it** — скільки чинних банів уже є всередині підмережі чи діапазону.
- **In the fail2ban log** — скільки спроб і банів цих адрес є в лозі fail2ban.
- **Jail-и** — кожен із тривалістю бану (`bantime`) і кількістю чинних банів.

Стрілками виберіть jail і натисніть `Enter`. Програма спитає ще раз, назвавши ціль, jail і тривалість бану; курсор стоїть на `Cancel`, тож випадковий `Enter` нічого не забанить. `Esc` скасовує на будь-якому кроці.

Бан діє стільки, скільки задано в `bantime` вибраного jail-а. Після бану в нижньому рядку з'являється підсумок, а дані оновлюються.

### Що програма не дасть забанити і про що попередить

Програма **відмовиться** банити:

- адреси localhost (`127.0.0.0/8`, `::1`), link-local, multicast, зарезервовані й широкомовну `255.255.255.255`, мережу `0.0.0.0/8`;
- діапазони, ширші за `/8` для IPv4 чи `/16` для IPv6: такий бан закрив би величезну частину інтернету.

Програма **поважає винятки fail2ban**: адреси й підмережі з `ignoreip` (у `jail.local`, `jail.d/` чи `[DEFAULT]`) fail2ban ніколи не банить, і через gof2b їх забанити теж не можна. Не можна забанити ні сам виняток, ні підмережу чи діапазон, що його містить. Винятки програма питає в самого fail2ban (`fail2ban-client get <jail> ignoreip`), тож бачить їх такими, як fail2ban їх застосовує, разом з успадкованими з `[DEFAULT]`. Імена хостів у `ignoreip` розв'язуються. Якщо в jail-і ввімкнено `ignoreself` (так за замовчуванням), винятками вважаються й адреси самого сервера.

Досить, щоб ціль була винятком хоча б одного jail-а: програма відмовляє банити її будь-де, бо бан в іншому jail-і однаково відрізав би адресу, яку мали не банити ніколи. У вікні видно кожен такий виняток і де саме його задано:

```n  NOT BANNED: it is an exception of fail2ban, which never bans its exceptions:
    ignoreip 192.0.2.5 in sshd, web — /etc/fail2ban/jail.local, line 3, [DEFAULT]
    ignoreip 198.51.100.0/24 in web — /etc/fail2ban/jail.d/web.local, line 4, [web]
```

Місце програма знаходить, читаючи файли fail2ban у `/etc/fail2ban` у тому порядку, в якому їх читає сам fail2ban: `jail.conf`, `jail.d/*.conf`, `jail.local`, `jail.d/*.local`. Показано файл, рядок і секцію — `[DEFAULT]` або секцію jail-а; значення, перенесені на наступні рядки, теж знаходяться. Якщо винятку немає в жодному файлі, програма так і пише: найімовірніше, його додали без конфігу, командою `fail2ban-client set <jail> addignoreip`. Для `ignoreself` показано, де його ввімкнено, або що це типове значення fail2ban.

Якщо ім'я хоста з `ignoreip` не розв'язується, перевірити його неможливо, і програма попереджає про це.

Тоді у вікні буде червоне `NOT BANNED` з поясненням, і списку jail-ів не буде.

Програма **попередить** червоним `WARNING`, але дозволить забанити, якщо ціль:

- містить адресу вашої SSH-сесії — ви б заблокували самі себе;
- містить адресу самого сервера;
- лежить у приватній мережі (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `fc00::/7`) — можна відрізати машини власної мережі;
- є великим діапазоном: ширшим за `/16` для IPv4 чи `/48` для IPv6.

Попередження повторюються у вікні підтвердження.

Адресу SSH-сесії програма бере зі змінних середовища `SSH_CONNECTION` або `SSH_CLIENT`. `sudo` зазвичай їх не передає, тож під `sudo` ця перевірка може не спрацювати; надійніше запускати gof2b у сесії, відкритій безпосередньо як root, або перевіряти адресу самому.

У режимі `offline copy` бан недоступний: він працює лише на сервері з fail2ban.

## Розбан

Натисніть `u` на рядку таблиці або у вікні деталей. Програма покаже, у яких jail-ах адреса забанена, і спитає, що робити:

```
╔═════════════════════ Unban ═════════════════════╗
║                                                 ║
║  Unban 203.0.113.5? It is banned in 2 jail(s):  ║
║                                                 ║
║  JAIL         BANNED AT            EXPIRES      ║
║  sshd         2026-12-21 15:30:00  in 55m00s    ║
║  apache-auth  2026-12-21 15:29:00  in 54m00s    ║
║                                                 ║
║      Cancel     All 2 jails     Only sshd       ║
║                                                 ║
╚═════════════════════════════════════════════════╝
```

| Кнопка | Дія |
|---|---|
| `Cancel` | нічого не робити |
| `All N jails` | розбанити в усіх jail-ах, де адреса забанена |
| `Only <jail>` | розбанити лише в jail-і того рядка, на якому стояв курсор |
| `Unban` | замість двох попередніх, коли адреса забанена лише в одному jail-і |

Курсор спочатку стоїть на `Cancel`, тому випадковий `Enter` нічого не розбанить. Між кнопками переходять `Tab` або стрілки, `Enter` натискає кнопку, `Esc` скасовує.

Після розбану в нижньому рядку з'явиться підсумок, а дані оновляться.

Підмережу розбанюють як окремий запис: поставте курсор на рядок із самою підмережею або знайдіть її клавішею `f`. Розбан однієї адреси бан підмережі не знімає.

У режимі `offline copy` розбан недоступний: він працює лише на сервері з fail2ban.

## Вкладка Stats

Клавіша `2`. Дві панелі: ліворуч таблиці, праворуч графік. У терміналі, вужчому за 120 колонок, панелі стоять одна під одною.

```
╔════════════ Bans per period ════════════╗┌──────────── Bans per hour ─────────────┐
║ fail2ban bans as of 2026-12-21 15:35:00 ║│ BANS PER HOUR, LAST 24 HOURS           │
║ source: 15 log file(s), /var/log/...    ║│                                        │
║                                         ║│ Dec 20 23:00  █████                 44 │
║ BANS PER PERIOD                         ║│ Dec 21 00:00  ████████████████████ 337 │
║                                         ║│ Dec 21 01:00  █████                 46 │
║ JAIL          1h   2h   6h  24h   48h   ║│ ...                                    │
║ sshd           5   11   24   91   148   ║│                                        │
║ apache-auth    1    2    5   19    46   ║│                                        │
║ TOTAL          6   13   29  110   194   ║│                                        │
║ unique IPs     6   13   29  109   190   ║│                                        │
║                                         ║│                                        │
║ REPEATEDLY BANNED IPs, LAST 48H         ║│                                        │
║                                         ║│                                        │
║ IP           BANS  LAST BAN        JAILS║│                                        │
║ 203.0.113.5  3     2026-12-21 ...  sshd ║│                                        │
╚═════════════════════════════════════════╝└────────────────────────────────────────┘
```

- **BANS PER PERIOD** — скільки банів видано за останню годину, 2, 6, 24 і 48 годин: окремо по кожному jail-у, разом (`TOTAL`) і скільки серед них різних адрес (`unique IPs`). Jail-и впорядковані за кількістю банів за 48 годин.
- **BANS PER HOUR** — бани за кожну з останніх 24 годин. Години рахуються за годинником, тож останній рядок — це поточна, ще не завершена година.
- **BANS BY COUNTRY** — лише за наявності [бази країн](data.md#країни-geoip): скільки банів отримали адреси кожної країни за ті самі періоди і яку частку від усіх банів за 48 годин це становить. Показано 15 країн з найбільшою кількістю банів, решту підсумовано рядком `N other countries`. Адреси, яких база не знає, — рядок `unknown`.
- **BANS BY JAIL AND COUNTRY, LAST 48H** — теж лише з базою країн: хто кого банив. Рядок на кожен jail, що банив за 48 годин; стовпці — 8 країн з найбільшою кількістю банів, `other` (решта країн), `??` (невідомі адреси) і `TOTAL`. Крапка означає нуль.
- **REPEATEDLY BANNED IPs** — до десяти адрес, які за 48 годин забанено більше одного разу, з кількістю банів, часом останнього та jail-ами.

Рядок `source` показує, звідки взято історію, а рядок `countries` — яку базу країн використано і від якої вона дати. У таблиці повторних банів тоді є і стовпець `CC`. Якщо історія коротша за 48 годин, під ним з'являється червоне `NOTE: the history only goes back to ...` — тоді довші періоди неповні. Чому так буває й що з цим робити, описано в розділі [Звідки беруться дані](data.md#історія-банів).

`Tab` перемикає курсор між панелями, стрілки прокручують панель з курсором. Розділи країн стоять у лівій панелі між таблицею періодів і повторними банами; якщо вони не вміщаються, прокрутіть панель.

Статистика рахує видані бани. Повторне застосування банів після перезапуску fail2ban і продовження терміну вже чинного бану до неї не входять.

## Вкладка Analysis

Клавіша `3`. Таблиці за весь наявний лог fail2ban: спроби за jail-ами, найактивніші незабанені адреси, що дають бани, рецидивісти, підмережі. Як читати кожну — на сторінці [Аналіз](analysis.md).

Аналіз рахується під час першого відкриття вкладки; для цього програма читає весь лог, що на великих логах займає секунду-дві. Далі він не оновлюється сам. `r` на цій вкладці рахує заново.

Стрілки прокручують текст.

## Вкладка Live

Клавіша `4`. Події з логу fail2ban у момент появи, найновіші вгорі:

```
 following /var/log/fail2ban.log | attempts shown (a switches)

 15:34:31  unban                 sshd                  192.0.2.12
 15:34:30  attempt               sshd                  192.0.2.11 (CN)
 15:34:01  BAN                   sshd                  192.0.2.10 (RU)
```

- Бани червоні, розбани зелені, помилки fail2ban червоні жирні.
- `a` ховає й повертає спроби (`attempt`): на зайнятому сервері їх багато, і серед них губляться бани.
- Після відкриття вкладки одразу видно останні події з кінця логу, а далі програма перевіряє лог щосекунди.
- Зберігаються останні 500 подій.
- Ротацію логу вкладка переживає сама: продовжує з нового файла.

Стеження починається під час першого відкриття вкладки й триває, доки працює програма. Якщо fail2ban не пише лог у файл, на вкладці буде пояснення замість подій.

## Вкладка Doctor

Клавіша `5`. Результат [перевірки налаштувань](doctor.md): проблеми, попередження й поради, що з ними робити.

Перевірка запускається сама один раз під час старту програми. Якщо вона щось знайшла, у верхньому рядку назва вкладки стає `Doctor 2!`. `r` на цій вкладці запускає перевірку знову, наприклад після виправлення налаштувань.

## Усі клавіші

| Клавіша | Дія |
|---|---|
| `1` – `5` | вкладки Bans, Stats, Analysis, Live, Doctor |
| `f` | знайти адресу: бани, причина, історія |
| `↑` `↓` `PgUp` `PgDn` `Home` `End` | рух по таблиці, списку або тексту |
| `Tab` | список jail-ів ↔ таблиця; на вкладці Stats — між панелями |
| `←` `→` | на вкладці Bans: у список jail-ів, назад у таблицю |
| `Enter` | деталі вибраної адреси; у списку jail-ів — перейти до його банів |
| `u` | розбанити вибрану адресу |
| `b` | забанити адресу, підмережу чи діапазон; у вікні деталей — показану адресу |
| `/` | фільтр таблиці банів |
| `Esc` | прибрати фільтр, закрити вікно, скасувати введення |
| `s` | змінити сортування |
| `a` | на вкладці Live: сховати або показати спроби |
| `r` | оновити дані зараз; на вкладках Analysis і Doctor — порахувати заново |
| `?` | довідка: версія, автор, ліцензія, усі клавіші. Якщо вікно не вміщається в термінал, `↑` `↓` його прокручують; будь-яка інша клавіша закриває |
| `q` | вийти; у вікні деталей — назад |
| `Ctrl+C` | вийти з будь-якого місця |

## Оновлення даних

Кожне оновлення заново питає fail2ban про всі jail-и й перечитує логи за останні 48 годин. Під час оновлення у верхньому рядку видно `loading ...`, екраном можна користуватися далі. Вибраний рядок після оновлення лишається вибраним, якщо бан ще чинний.

Автоматично оновлюються вкладки Bans і Stats. Live оновлюється сама щосекунди. Analysis і Doctor рахуються один раз і заново — лише по `r`.

Деталі адреси, аналіз і перевірка читають увесь лог fail2ban. Прочитаний лог програма тримає в пам'яті одну хвилину, тож кілька пошуків підряд не перечитують його щоразу.

Поки відкрите вікно розбану або довідки, автоматичне оновлення чекає.

---

# Interactive screen

**Українською:** [вгорі](#).

Start it with `gof2b` and no arguments, or with `gof2b tui`:

```bash
sudo gof2b
sudo gof2b --refresh 30     # refresh the data every 30 seconds
sudo gof2b --refresh 0      # do not refresh by itself
```

Without the flag the data is refreshed once a minute. To refresh at once, press `r`.

## Screen layout

```
 gof2b  1 Bans  2 Stats  3 Analysis  4 Live  5 Doctor 2!  | 4 bans in 2 jails | updated 15:35:00 | refresh 60s
┌─────── Jails ──────┐┌──────────────── Banned IPs: 4 | sort: newest first ─────────────────┐
│ All jails        4 ││ BANNED AT             JAIL         IP            BAN#  EXPIRES      │
│ apache-auth      2 ││ 2026-12-21 15:30:00   sshd         203.0.113.5   2     in 55m00s    │
│ empty-jail       0 ││ 2026-12-21 15:29:00   apache-auth  203.0.113.5   1     in 54m00s    │
│ sshd             2 ││ 2026-12-21 12:35:00   sshd         198.51.100.7  1     in 21h00m    │
│                    ││ 2026-11-21 15:35:00   apache-auth  192.0.2.0/24  1     permanent    │
└────────────────────┘└─────────────────────────────────────────────────────────────────────┘
 Enter details  u unban  b ban  f find IP  / filter  s sort  Tab <- -> jails  r reload  ? help  q quit
```

The top and the bottom line sit on a blue bar, so that they stand apart from the content whatever colours the terminal uses. At the top left, on green, is the name `gof2b`; the active tab is in gold, and so are the keys in the hints.

- **The top line.** Five tabs, the number of bans and of the jails holding them, the time of the last refresh, and the mode: `refresh 60s`, or `offline copy` when the program works from a [copy of the data](data.md#working-with-a-copy-of-the-data). A red `2!` badge next to `Doctor` means the [setup check-up](doctor.md#setup-check-up-doctor) found two problems or warnings.
- **The bottom line.** The keys for the current window. Messages appear here too: on green for a successful unban, on red for errors. A message goes away at the next key press.

| Tab | Key | What it holds |
|---|---|---|
| Bans | `1` | who is banned now |
| Stats | `2` | bans by period, hour and country |
| Analysis | `3` | attempts, what bans achieve, repeat offenders, subnets |
| Live | `4` | bans and attempts as they happen |
| Doctor | `5` | a check-up of the fail2ban setup |

From any tab, the `f` key opens the [address search](#finding-an-address), and `b` [banning an address or a range](#banning-an-address-or-a-range).

## Bans tab

On the left is the list of jails with the number of banned addresses in each. On the right is the table of bans.

| Column | What it shows |
|---|---|
| `BANNED AT` | when the address was banned |
| `JAIL` | the jail that banned it |
| `IP` | the address or subnet, such as `192.0.2.0/24` |
| `CC` | the country code of the address; `-` if the database does not know it. The column is there only when a [GeoLite2 database](data.md#countries-geoip) is found |
| `BAN#` | which ban of the address in this jail it is; from the third on it is shown in red. The column is there when the fail2ban database keeps the count (fail2ban 0.11 and later) |
| `EXPIRES` | how long the ban still lasts: `in 5h12m`, `in 2d03h`; `permanent` for a ban without end; `-` if unknown |

An address banned in several jails takes several rows, one per jail.

When there is nothing to show, the table has one grey row that says why: `Nothing is banned.`, `Nothing is banned in <jail>.` or `No bans match the filter.`

The table's title tells how many rows are shown, the sort order and the filter in use: `Banned IPs: 3 of 2966 | sort: newest first | filter: 203.0.113`.

### Choosing a jail

The `↑` `↓` arrows move the panel that is active. At the start the table is active. The active panel has a yellow frame and title and a reversed selection; in the other one the selected row is only underlined.

`←` or `Tab` moves to the jail list. Choose a jail with the arrows, and the table at once shows only its bans. The `All jails` row brings back all of them. `Enter`, `→` or `Tab` again goes back to the table.

### Filter

Press `/` and start typing: the table narrows as you type. It looks for a part of the address or of the jail name, in any case. When countries are shown, the filter also finds a country code, but only a whole one: `sg` shows the addresses from Singapore.

- `Enter` keeps the filter and goes back to the table.
- `Esc` while typing cancels the filter.
- `Esc` in the table removes a kept filter.

The filter and the chosen jail work together. The filter looks only among the banned addresses; to learn about any address, use the [search](#finding-an-address).

### Sorting

The `s` key cycles through the orders:

1. `newest first` — the newest bans on top (the order at the start);
2. `oldest first` — the oldest on top;
3. `expires soonest` — the bans that end first; those without end last;
4. `IP` — by address, numerically: `9.0.0.1` before `10.0.0.1`;
5. `jail` — by jail name, the newest first within a jail;
6. `country` — by country code, unknown ones last. Only when countries are shown;
7. `most banned` — by ban number, the most frequent offenders on top. Only when there is a `BAN#` column.

## Finding an address

Press `f` on any tab. A `find IP:` line appears at the bottom: type an address or a subnet and press `Enter`. Any address can be looked up: banned now, banned in the past, or one that only made attempts.

It opens the same window as `Enter` on a row of the table, the [address details](#address-details): where and when it is banned, why, what the log says about it. There, too, the `u` key unbans it.

- `Esc` while typing cancels.
- If what you typed is not an address, a red `... is not an IP address or subnet` appears at the bottom.
- `Esc` in the details window goes back to the tab you searched from.
- `f` in the details window looks up the next address.

## Address details

`Enter` on a row of the table, or a search with `f`, opens everything known about the address:

```
╔══════════════════════════════════ 203.0.113.5 ═══════════════════════════════════╗
║ 203.0.113.5 (SG, Singapore) is banned in 1 jail(s):                              ║
║                                                                                  ║
║ BANNED AT            JAIL       IP           CC  BAN#  EXPIRES                   ║
║ 2026-12-21 00:31:43  modsecure  203.0.113.5  SG  2     in 1d08h                  ║
║                                                                                  ║
║ Why modsecure banned it on 2026-12-21 00:31:43 (ban #2, for 2d00h, 3 failures):  ║
║                                                                                  ║
║   [Sun Dec 20 10:04:34 2026] [security2:error] [client 203.0.113.5:61370] Mod... ║
║   [Sun Dec 20 10:04:38 2026] [security2:error] [client 203.0.113.5:37743] Mod... ║
║                                                                                  ║
║ In the fail2ban log since 2026-12-07 00:42: 4 attempt(s), 1 ban(s),              ║
║ first seen 2026-12-20 10:04:34, last seen 2026-12-21 00:31:42                    ║
║                                                                                  ║
║ TIME                 JAIL       EVENT                                            ║
║ 2026-12-21 00:31:42  modsecure  BAN                                              ║
║ 2026-12-21 00:31:42  modsecure  attempt                                          ║
║ 2026-12-20 10:04:38  modsecure  attempt                                          ║
║                                                                                  ║
║ 37 other banned address(es) in 203.0.113.0/24:                                   ║
║ 203.0.113.2  203.0.113.9  203.0.113.14 ... and 29 more                           ║
╚══════════════════════════════════════════════════════════════════════════════════╝
```

The parts from top to bottom:

- **is banned in** — the jails where the address is banned now, with the time of the ban, the ban number and the time left. With a country database, the code and name of the country follow the address. For an address not banned this reads `is not banned in any jail`.
- **is inside banned subnet(s)** — appears when the address falls within a banned subnet.
- **Why ... banned it** — the reason: the lines of the service's log that triggered the ban, for each jail. The heading tells which ban it is, for how long, and how many failures were counted. fail2ban keeps these lines in its database; the last ban in each jail is shown, even when it is over. Long lines are wrapped to the width of the window, their continuation indented, so that each log line reads as a block of its own; when the window is resized, the text is wrapped again. Lines longer than 1000 characters are cut, and up to 10 lines are shown; `gof2b find <ip> --json` gives them in full.
- **In the fail2ban log** — a summary and the events of the fail2ban log, the newest on top, up to 30 of them:

  | Event | Meaning |
  |---|---|
  | `attempt` | the filter recorded a failure |
  | `BAN` | the address was banned |
  | `unban` | the ban ended or was lifted |
  | `ban extended` | a repeat offender got a longer ban |
  | `ban restored` | the ban was restored after fail2ban restarted |
  | `attempt while banned` | a banned address reached the ban threshold again |

  If fail2ban does not log to a file, a list of bans, `Ban history`, stands in for the events.
- **other banned address(es) in** — how many more addresses of the same `/24` subnet are banned now, with the first eight. Many neighbours mean one operator; see [subnets in the analysis](analysis.md#banned-addresses-by-subnet).

The arrows scroll the text. Sideways scrolling with `←` `→` is needed at most for wide tables in a narrow terminal: the text wraps by itself. `u` unbans this address, `b` bans it. `f` looks up another one. `Esc`, `Backspace` or `q` go back.

## Banning an address or a range

Press `b` on any tab. A `ban IP, subnet or range:` line appears at the bottom: type what to ban and press `Enter`. In the details window of an address, `b` fills in that address: look an address up with `f`, see what it did, and ban it right there.

You can type:

| What | Example |
|---|---|
| one address | `203.0.113.7`, `2001:db8::1` |
| a subnet | `203.0.113.0/24` |
| a range | `203.0.113.10-203.0.113.40` |

fail2ban does not take a range itself, so the program splits it into the fewest subnets that cover exactly it and bans each. If that takes more than 32 subnets, the program asks for one subnet instead and suggests which. A subnet written with host bits set (`203.0.113.77/24`) is aligned (`203.0.113.0/24`), with a warning.

Then a window opens with everything known about the target and the list of jails:

```
╔═════════════════════════════════════ Ban ══════════════════════════════════════╗
║                                                                                ║
║  203.0.113.100-203.0.113.200: 101 addresses, banned as 6 subnets:              ║
║    203.0.113.100/30 203.0.113.104/29 203.0.113.112/28 203.0.113.128/26 ...     ║
║  Countries: RU Russia 63%, CN China 28%, unknown 9%                            ║
║  In the fail2ban log: 1 attempt(s), 0 ban(s), last seen 2026-12-30 11:00:00    ║
║                                                                                ║
║  Ban it in which jail?                                                         ║
║   blacklist   bans for ever, 0 banned now                                      ║
║   sshd        bans for 1d00h, 1 banned now                                     ║
║   web         bans for 10m00s, 0 banned now                                    ║
║                                                                                ║
║  Up Down choose  Enter ban in this jail  Esc cancel                            ║
╚════════════════════════════════════════════════════════════════════════════════╝
```

- **Country.** For one address, its country. For a subnet or a range, the shares of the countries: which part of the addresses belongs to which country according to the database. `unknown` is the part the database does not know. Without a [country database](data.md#countries-geoip) the line is not there.
- **Already banned** — the target is banned in that jail already; such a jail is not offered.
- **Inside a banned subnet** — the target lies in a subnet that is banned already.
- **Banned now inside it** — how many bans in force there already are inside the subnet or range.
- **In the fail2ban log** — how many attempts and bans of these addresses the fail2ban log has.
- **The jails** — each with its ban length (`bantime`) and its number of bans in force.

Choose a jail with the arrows and press `Enter`. The program asks once more, naming the target, the jail and the ban length; the cursor starts on `Cancel`, so a stray `Enter` bans nothing. `Esc` cancels at any step.

The ban lasts as long as the chosen jail's `bantime`. After the ban, the bottom line tells what was done and the data is refreshed.

### What the program refuses to ban, and what it warns about

The program **refuses** to ban:

- localhost addresses (`127.0.0.0/8`, `::1`), link-local, multicast and reserved addresses, the broadcast `255.255.255.255`, the `0.0.0.0/8` network;
- ranges wider than `/8` for IPv4 or `/16` for IPv6: such a ban would shut off a huge part of the internet.

The program **respects the exceptions of fail2ban**: the addresses and subnets of `ignoreip` (in `jail.local`, `jail.d/` or `[DEFAULT]`) are never banned by fail2ban, and they cannot be banned through gof2b either. Neither the exception itself nor a subnet or range that contains it can be banned. The program asks fail2ban itself for the exceptions (`fail2ban-client get <jail> ignoreip`), so it sees them as fail2ban applies them, those inherited from `[DEFAULT]` included. Host names in `ignoreip` are resolved. When a jail has `ignoreself` on (the default), the server's own addresses count as exceptions too.

It is enough for the target to be an exception of one jail: the program refuses to ban it anywhere, since a ban in another jail would still shut out an address meant never to be banned. The window shows each such exception and where exactly it is set:

```n  NOT BANNED: it is an exception of fail2ban, which never bans its exceptions:
    ignoreip 192.0.2.5 in sshd, web — /etc/fail2ban/jail.local, line 3, [DEFAULT]
    ignoreip 198.51.100.0/24 in web — /etc/fail2ban/jail.d/web.local, line 4, [web]
```

The program finds the place by reading the fail2ban files in `/etc/fail2ban` in the order fail2ban itself reads them: `jail.conf`, `jail.d/*.conf`, `jail.local`, `jail.d/*.local`. It shows the file, the line and the section — `[DEFAULT]` or the jail's own; values continued on the following lines are found too. When the exception is in none of the files, the program says so: most likely it was added without the configuration, with `fail2ban-client set <jail> addignoreip`. For `ignoreself` it shows where it is turned on, or that it is fail2ban's default.

When a host name of `ignoreip` does not resolve, it cannot be checked, and the program warns about it.

The window then shows a red `NOT BANNED` with the reason, and no list of jails.

The program **warns** in red with `WARNING`, but lets you ban, when the target:

- contains the address of your SSH session: you would lock yourself out;
- contains an address of the server itself;
- lies in a private network (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `fc00::/7`): it can cut off machines of your own network;
- is a large range: wider than `/16` for IPv4 or `/48` for IPv6.

The warnings are repeated in the confirmation window.

The program takes the address of the SSH session from the `SSH_CONNECTION` or `SSH_CLIENT` environment variables. `sudo` usually does not pass them on, so under `sudo` this check may not work; it is safer to run gof2b in a session opened as root directly, or to check the address yourself.

In `offline copy` mode banning is not available: it works only on the server running fail2ban.

## Unbanning

Press `u` on a row of the table or in the details window. The program shows the jails the address is banned in and asks what to do:

```
╔═════════════════════ Unban ═════════════════════╗
║                                                 ║
║  Unban 203.0.113.5? It is banned in 2 jail(s):  ║
║                                                 ║
║  JAIL         BANNED AT            EXPIRES      ║
║  sshd         2026-12-21 15:30:00  in 55m00s    ║
║  apache-auth  2026-12-21 15:29:00  in 54m00s    ║
║                                                 ║
║      Cancel     All 2 jails     Only sshd       ║
║                                                 ║
╚═════════════════════════════════════════════════╝
```

| Button | Action |
|---|---|
| `Cancel` | do nothing |
| `All N jails` | unban it in every jail it is banned in |
| `Only <jail>` | unban it only in the jail of the row the cursor was on |
| `Unban` | instead of the two above, when the address is banned in one jail only |

The cursor starts on `Cancel`, so a stray `Enter` unbans nothing. `Tab` or the arrows move between the buttons, `Enter` presses one, `Esc` cancels.

After the unban, the bottom line tells what was done and the data is refreshed.

A subnet is unbanned as an entry of its own: put the cursor on the row of the subnet itself, or look it up with `f`. Unbanning one address does not lift the ban of its subnet.

In `offline copy` mode unbanning is not available: it works only on the server running fail2ban.

## Stats tab

Key `2`. Two panels: the tables on the left, the chart on the right. In a terminal narrower than 120 columns they stand one above the other.

```
╔════════════ Bans per period ════════════╗┌──────────── Bans per hour ─────────────┐
║ fail2ban bans as of 2026-12-21 15:35:00 ║│ BANS PER HOUR, LAST 24 HOURS           │
║ source: 15 log file(s), /var/log/...    ║│                                        │
║                                         ║│ Dec 20 23:00  █████                 44 │
║ BANS PER PERIOD                         ║│ Dec 21 00:00  ████████████████████ 337 │
║                                         ║│ Dec 21 01:00  █████                 46 │
║ JAIL          1h   2h   6h  24h   48h   ║│ ...                                    │
║ sshd           5   11   24   91   148   ║│                                        │
║ apache-auth    1    2    5   19    46   ║│                                        │
║ TOTAL          6   13   29  110   194   ║│                                        │
║ unique IPs     6   13   29  109   190   ║│                                        │
║                                         ║│                                        │
║ REPEATEDLY BANNED IPs, LAST 48H         ║│                                        │
║                                         ║│                                        │
║ IP           BANS  LAST BAN        JAILS║│                                        │
║ 203.0.113.5  3     2026-12-21 ...  sshd ║│                                        │
╚═════════════════════════════════════════╝└────────────────────────────────────────┘
```

- **BANS PER PERIOD** — how many bans were issued in the last hour, 2, 6, 24 and 48 hours: per jail, in all (`TOTAL`), and how many different addresses among them (`unique IPs`). The jails are ordered by their bans in 48 hours.
- **BANS PER HOUR** — the bans of each of the last 24 hours. The hours follow the clock, so the last row is the current hour, not yet over.
- **BANS BY COUNTRY** — only with a [country database](data.md#countries-geoip): how many bans the addresses of each country got in the same periods, and their share of all bans in 48 hours. The 15 countries with the most bans are listed, the rest summed up in an `N other countries` row. Addresses the database does not know make the `unknown` row.
- **BANS BY JAIL AND COUNTRY, LAST 48H** — also only with a country database: which jail banned whom. A row for each jail that banned in 48 hours; the columns are the 8 countries with the most bans, `other` (the other countries), `??` (unknown addresses) and `TOTAL`. A dot means zero.
- **REPEATEDLY BANNED IPs** — up to ten addresses banned more than once in 48 hours, with the number of bans, the time of the last one and the jails.

The `source` line tells where the history comes from, and the `countries` line which country database is used and how recent it is. The table of repeated bans then has a `CC` column too. If the history is shorter than 48 hours, a red `NOTE: the history only goes back to ...` appears under it: the longer periods are then incomplete. Why this happens and what to do: [Where the data comes from](data.md#ban-history).

`Tab` switches between the panels, the arrows scroll the panel with the cursor. The country tables stand in the left panel, between the periods and the repeated bans; scroll the panel if they do not fit.

The statistics count the bans issued. Bans re-applied after fail2ban restarts, and longer terms given to bans in force, are not counted.

## Analysis tab

Key `3`. Tables over the whole fail2ban log at hand: attempts by jail, the busiest addresses that are not banned, what bans achieve, repeat offenders, subnets. How to read each one: [Analysis](analysis.md#analysis).

The analysis is computed when the tab is first opened; the program then reads the whole log, which takes a second or two for a large one. It is not refreshed by itself afterwards. `r` on this tab computes it again.

The arrows scroll the text.

## Live tab

Key `4`. The events of the fail2ban log as they happen, the newest on top:

```
 following /var/log/fail2ban.log | attempts shown (a switches)

 15:34:31  unban                 sshd                  192.0.2.12
 15:34:30  attempt               sshd                  192.0.2.11 (CN)
 15:34:01  BAN                   sshd                  192.0.2.10 (RU)
```

- Bans are red, unbans green, fail2ban's errors bold red.
- `a` hides and shows the attempts (`attempt`): a busy server has many, and the bans get lost among them.
- When the tab opens, the last events from the end of the log are there at once; after that the program checks the log every second.
- The last 500 events are kept.
- The tab survives log rotation: it goes on with the new file.

Following starts when the tab is first opened and lasts as long as the program runs. If fail2ban does not log to a file, the tab says so instead of showing events.

## Doctor tab

Key `5`. The result of the [setup check-up](doctor.md#setup-check-up-doctor): problems, warnings, and advice on what to do about them.

The check-up runs by itself once, when the program starts. If it finds something, the tab's name in the top line becomes `Doctor 2!`. `r` on this tab runs the check-up again, for instance after you have fixed the setup.

## All keys

| Key | Action |
|---|---|
| `1` – `5` | the Bans, Stats, Analysis, Live and Doctor tabs |
| `f` | find an address: its bans, the reason, its history |
| `↑` `↓` `PgUp` `PgDn` `Home` `End` | move in a table, list or text |
| `Tab` | jail list ↔ table; on the Stats tab, between the panels |
| `←` `→` | on the Bans tab: to the jail list, back to the table |
| `Enter` | details of the selected address; in the jail list, go to its bans |
| `u` | unban the selected address |
| `b` | ban an address, a subnet or a range; in the details window, the address shown |
| `/` | filter the table of bans |
| `Esc` | remove the filter, close a window, cancel typing |
| `s` | change the sort order |
| `a` | on the Live tab: hide or show the attempts |
| `r` | refresh now; on the Analysis and Doctor tabs, compute again |
| `?` | help: version, author, licence, all keys. If the window does not fit the terminal, `↑` `↓` scroll it; any other key closes it |
| `q` | quit; in the details window, go back |
| `Ctrl+C` | quit from anywhere |

## Data refresh

Every refresh asks fail2ban again about all the jails and reads the logs of the last 48 hours. While it runs, the top line shows `loading ...`, and the screen can be used as usual. The selected row stays selected after the refresh if its ban is still in force.

The Bans and Stats tabs are refreshed by themselves. Live updates itself every second. Analysis and Doctor are computed once, and again only on `r`.

The address details, the analysis and the check-up read the whole fail2ban log. The program keeps a log it has read in memory for one minute, so several searches in a row do not read it again each time.

While the unban or the help window is open, the automatic refresh waits.

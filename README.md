# gof2b

Консольна утиліта для [fail2ban](https://github.com/fail2ban/fail2ban): хто й коли забанений, чому, звідки, статистика, аналіз і перевірка налаштувань, розбан — в інтерактивному екрані на зразок goaccess, у командах для скриптів і в HTML-звіті.

*A terminal tool for fail2ban: who is banned, when and why, statistics, analysis and a check-up of the setup, unbanning — in an interactive screen, in commands for scripts, and in an HTML report. The documentation is in Ukrainian; the program speaks English.*

```
 gof2b  1 Bans  2 Stats  3 Analysis  4 Live  5 Doctor  | 2512 bans in 7 jails | updated 19:22:42 | refresh 60s
┌─────── Jails ──────┐┌──────────────── Banned IPs: 2512 | sort: newest first ───────────────────┐
│ All jails     2512 ││ BANNED AT            JAIL       IP             CC  BAN#  EXPIRES        │
│ modsecure     2401 ││ 2026-12-21 19:21:07  modsecure  203.0.113.35   SG  3     in 3d23h       │
│ sshd            98 ││ 2026-12-21 19:18:40  sshd       198.51.100.7   CN  1     in 23h55m      │
│ apache-auth     13 ││ 2026-12-21 19:02:13  modsecure  192.0.2.140    HK  1     in 23h39m      │
└────────────────────┘└─────────────────────────────────────────────────────────────────────────┘
 Enter details  u unban  f find IP  / filter  s sort  Tab <- -> jails  r reload  ? help  q quit
```

## Можливості

- **Список банів** по всіх jail-ах: час бану, IP, країна, котрий це бан адреси, скільки лишилось; фільтр і сортування.
- **Усе про адресу**: де забанена, чому (рядки логу, через які спрацював бан), що робила за логом fail2ban, сусіди по підмережі; розбан тут же.
- **Статистика** за 1, 2, 6, 24 і 48 годин, за годинами, за країнами і в розрізі jail-ів.
- **Аналіз**: спроби, чи зупиняють бани порушників, рецидивісти, підмережі, які варто банити цілком.
- **Перевірка налаштувань** (`gof2b doctor`): типові помилки fail2ban і що з ними робити.
- **Наживо**: бани й спроби в момент появи.
- **HTML-звіт** одним файлом, з графіком і таблицями.
- Країни — з бази MaxMind GeoLite2, якщо вона встановлена.

Один файл без залежностей: скопіювали на сервер — і запускаєте.

## Швидкий старт

```bash
sudo ./gof2b                 # інтерактивний екран
sudo ./gof2b find 203.0.113.5
sudo ./gof2b doctor
sudo ./gof2b report -o f2b.html
```

## Збірка

Потрібен Go 1.27 або новіший. Програма на чистому Go, тож збирається на будь-якій системі під будь-яку:

```bash
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o gof2b .
go test ./...
```

Або одразу встановити з репозиторію:

```bash
go install github.com/m4gur4/gof2b@latest
```

## Документація

Українською, у теці [doc](doc/README.md): встановлення, екран і клавіші, команди, аналіз, перевірка налаштувань, звіт, джерела даних, вирішення проблем.

## Ліцензія

Автор — Sandy. gof2b — вільна програма: її можна використовувати, змінювати й поширювати на умовах [GNU General Public License версії 3 або пізнішої](LICENSE). Програма постачається без жодних гарантій.

Ліцензії бібліотек, вбудованих у програму, — у [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt). Докладніше — [doc/license.md](doc/license.md).

# gof2b

**Українська** · [English](#gof2b-in-english)

Консольна утиліта для [fail2ban](https://github.com/fail2ban/fail2ban): хто й коли забанений, чому, звідки, статистика, аналіз і перевірка налаштувань, розбан — в інтерактивному екрані на зразок goaccess, у командах для скриптів і в HTML-звіті.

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
- **Усе про адресу**: де забанена, чому (рядки логу, через які спрацював бан), що робила за логом fail2ban, сусіди по підмережі; бан і розбан тут же.
- **Бан** адреси, підмережі чи діапазону: спершу видно, яким країнам вони належать, потім вибір jail-а й підтвердження. Винятків fail2ban (`ignoreip`), localhost і пів інтернету забанити не дасть, а про власну SSH-сесію попередить.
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

У теці [doc](doc/README.md), українською та англійською: встановлення, екран і клавіші, команди, аналіз, перевірка налаштувань, звіт, джерела даних, вирішення проблем. Програма сама виводить усе англійською.

## Ліцензія

Автор — Sandy. gof2b — вільна програма: її можна використовувати, змінювати й поширювати на умовах [GNU General Public License версії 3 або пізнішої](LICENSE). Програма постачається без жодних гарантій.

Ліцензії бібліотек, вбудованих у програму, — у [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt). Докладніше — [doc/license.md](doc/license.md).

---

# gof2b in English

[Українська](#gof2b) · **English**

A terminal tool for [fail2ban](https://github.com/fail2ban/fail2ban): who is banned and when, why, from where, statistics, analysis and a check-up of the setup, unbanning — in an interactive screen in the manner of goaccess, in commands for scripts, and in an HTML report.

## Features

- **The list of bans** in every jail: the time of the ban, the IP, the country, which ban of the address it is, the time left; filter and sorting.
- **Everything about an address**: where it is banned, why (the log lines that triggered the ban), what it did according to the fail2ban log, its subnet neighbours; ban or unban it right there.
- **Banning** an address, a subnet or a range: first you see which countries it belongs to, then you choose the jail and confirm. It will not ban the exceptions of fail2ban (`ignoreip`), localhost or half the internet, and warns about your own SSH session.
- **Statistics** for 1, 2, 6, 24 and 48 hours, by hour, by country and by jail.
- **Analysis**: attempts, whether bans stop the offenders, repeat offenders, subnets worth banning whole.
- **Setup check-up** (`gof2b doctor`): the usual fail2ban mistakes and what to do about them.
- **Live**: bans and attempts as they happen.
- **An HTML report** in one file, with a chart and tables.
- Countries from the MaxMind GeoLite2 database, when it is installed.

A single file with no dependencies: copy it to the server and run it.

## Quick start

```bash
sudo ./gof2b                 # the interactive screen
sudo ./gof2b find 203.0.113.5
sudo ./gof2b doctor
sudo ./gof2b report -o f2b.html
```

## Building

Go 1.27 or newer is needed. The program is pure Go, so any system builds it for any other:

```bash
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o gof2b .
go test ./...
```

Or install it straight from the repository:

```bash
go install github.com/m4gur4/gof2b@latest
```

## Documentation

In the [doc](doc/README.md#gof2b-user-documentation) folder, in Ukrainian and English: installation, the screen and its keys, the commands, the analysis, the setup check-up, the report, where the data comes from, troubleshooting. The program itself speaks English.

## License

Author: Sandy. gof2b is free software: you can use, change and redistribute it under the terms of the [GNU General Public License, version 3 or later](LICENSE). It comes with no warranty.

The licences of the libraries built into the program are in [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt). More in [doc/license.md](doc/license.md#license).

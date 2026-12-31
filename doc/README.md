# gof2b — документація користувача

**English:** [below](#gof2b-user-documentation).

Версія 0.10.0. Автор — Sandy. Вільна програма під ліцензією [GNU GPL версії 3 або пізнішої](license.md), без гарантій.

gof2b показує, кого й коли забанив fail2ban, дає розбанити адресу та рахує статистику банів. Працює в терміналі: є інтерактивний екран і окремі команди для скриптів.

Це один файл без залежностей: копіюєте на сервер і запускаєте.

> **Стан:** рання версія. Інтерактивний екран, команди та перевірка налаштувань уже працюють на живих серверах із fail2ban 1.1.0; HTML-звіт і аналіз перевірено на копії даних із сервера. Розбан на живому сервері ще не перевірявся.

## Швидкий старт

```bash
sudo ./gof2b              # інтерактивний екран
sudo ./gof2b list --last 20
sudo ./gof2b find 203.0.113.5
sudo ./gof2b unban 203.0.113.5
sudo ./gof2b ban 203.0.113.0/24  # країна, вибір jail-а, підтвердження
sudo ./gof2b stats
sudo ./gof2b report -o f2b.html   # HTML-звіт одним файлом
sudo ./gof2b analyze              # спроби, користь від банів, рецидивісти
sudo ./gof2b doctor               # перевірка налаштувань fail2ban
```

`sudo` потрібен, бо fail2ban відповідає лише користувачу root.

## Що вміє

| Завдання | Інтерактивний екран | Команда |
|---|---|---|
| Список забанених IP з часом бану та jail-ом | вкладка **Bans** | `gof2b list` |
| Останні N банів загалом або в кожному jail-і | сортування та вибір jail-а | `gof2b list --last N`, `--per-jail N` |
| У яких jail-ах забанена адреса й коли | **Enter** на рядку | `gof2b find <ip>` |
| Розбан з попереднім показом усіх jail-ів | клавіша **u** | `gof2b unban <ip>` |
| Бан адреси, підмережі чи діапазону: країна, вибір jail-а, підтвердження | клавіша **b** | `gof2b ban <ip>` |
| Бани за 1, 2, 6, 24 і 48 годин, графік за годинами | вкладка **Stats** | `gof2b stats` |
| Звіт для браузера: графік за 48 годин, таблиці, повний список банів | — | `gof2b report` |
| Код країни біля кожної адреси, якщо встановлено GeoLite2 | стовпець **CC** | стовпець `CC` у виводі |
| Статистика за країнами: загалом і в розрізі jail-ів | вкладка **Stats** | `gof2b stats`, `gof2b report` |
| Усе про одну адресу: де забанена, чому (рядки логу), що робила, сусіди по підмережі | клавіша **f** або **Enter** | `gof2b find <ip>` |
| Спроби, користь від банів, рецидивісти, підмережі | вкладка **Analysis** | `gof2b analyze` |
| Перевірка налаштувань fail2ban на типові помилки | вкладка **Doctor** | `gof2b doctor` |
| Бани і спроби в момент появи | вкладка **Live** | — |

## Розділи

- [Встановлення та запуск](install.md) — вимоги, копіювання на сервер, збірка з коду.
- [Інтерактивний екран](tui.md) — вкладки, клавіші, фільтр, бан і розбан.
- [Команди](commands.md) — `list`, `find`, `ban`, `unban`, `stats`, прапорці, JSON, коди завершення.
- [Аналіз](analysis.md) — як читати таблиці спроб, користі від банів, рецидивістів і підмереж.
- [Перевірка налаштувань](doctor.md) — що перевіряє `gof2b doctor` і що робити зі знахідками.
- [HTML-звіт](report.md) — що в ньому, створення за розкладом, кому його можна показувати.
- [Звідки беруться дані](data.md) — fail2ban-client, логи, база, робота з копією даних без сервера.
- [Проблеми та рішення](troubleshooting.md).
- [Ліцензія](license.md) — що дозволяє GPL і що треба робити, передаючи програму іншим.

Увесь текст, який виводить програма, англійською.

Кожна сторінка документації написана двома мовами: спершу українською, нижче — англійською.

---

# gof2b user documentation

**Українською:** [вгорі](#).

Version 0.10.0. Author: Sandy. Free software under the [GNU GPL version 3 or later](license.md#license), with no warranty.

gof2b shows whom fail2ban has banned and when, lets you unban an address, and counts the bans. It runs in a terminal: there is an interactive screen and separate commands for scripts.

It is a single file with no dependencies: copy it to the server and run it.

> **Status:** an early version. The interactive screen, the commands and the setup check-up already run on live servers with fail2ban 1.1.0; the HTML report and the analysis have been tested on a copy of a server's data. Unbanning has not yet been tried on a live server.

## Quick start

```bash
sudo ./gof2b              # the interactive screen
sudo ./gof2b list --last 20
sudo ./gof2b find 203.0.113.5
sudo ./gof2b unban 203.0.113.5
sudo ./gof2b ban 203.0.113.0/24  # its country, a choice of jail, a confirmation
sudo ./gof2b stats
sudo ./gof2b report -o f2b.html   # an HTML report in one file
sudo ./gof2b analyze              # attempts, what bans achieve, repeat offenders
sudo ./gof2b doctor               # a check-up of the fail2ban setup
```

`sudo` is needed because fail2ban answers only to root.

## What it does

| Task | Interactive screen | Command |
|---|---|---|
| The banned IPs with the time of the ban and the jail | **Bans** tab | `gof2b list` |
| The last N bans overall or in each jail | sorting and the jail list | `gof2b list --last N`, `--per-jail N` |
| In which jails an address is banned, and when | **Enter** on a row | `gof2b find <ip>` |
| Unbanning, after showing every jail the address is banned in | **u** key | `gof2b unban <ip>` |
| Banning an address, a subnet or a range: its country, a choice of jail, a confirmation | **b** key | `gof2b ban <ip>` |
| Bans in the last 1, 2, 6, 24 and 48 hours, a chart by hour | **Stats** tab | `gof2b stats` |
| A report for the browser: a 48-hour chart, tables, every ban | — | `gof2b report` |
| The country code of every address, when GeoLite2 is installed | **CC** column | `CC` column in the output |
| Statistics by country: overall and by jail | **Stats** tab | `gof2b stats`, `gof2b report` |
| Everything about one address: where it is banned, why (the log lines), what it did, its subnet neighbours | **f** key or **Enter** | `gof2b find <ip>` |
| Attempts, what bans achieve, repeat offenders, subnets | **Analysis** tab | `gof2b analyze` |
| A check of the fail2ban setup for the usual mistakes | **Doctor** tab | `gof2b doctor` |
| Bans and attempts as they happen | **Live** tab | — |

## Contents

- [Installation and running](install.md#installation-and-running) — requirements, copying to the server, building from source.
- [The interactive screen](tui.md#interactive-screen) — tabs, keys, filter, banning and unbanning.
- [Commands](commands.md#commands) — `list`, `find`, `ban`, `unban`, `stats`, flags, JSON, exit codes.
- [Analysis](analysis.md#analysis) — how to read the tables of attempts, ban effectiveness, repeat offenders and subnets.
- [Setup check-up](doctor.md#setup-check-up-doctor) — what `gof2b doctor` checks and what to do about its findings.
- [HTML report](report.md#html-report) — what is in it, making it on a schedule, who may see it.
- [Where the data comes from](data.md#where-the-data-comes-from) — fail2ban-client, the logs, the database, working from a copy of the data without the server.
- [Troubleshooting](troubleshooting.md#troubleshooting).
- [License](license.md#license) — what the GPL allows and what to do when you pass the program on.

Everything the program prints is in English.

Every page of this documentation is in two languages: Ukrainian first, English below.

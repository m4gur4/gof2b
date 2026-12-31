# Встановлення та запуск

**English:** [below](#installation-and-running).

## Вимоги

- Linux x86-64. Для іншої архітектури програму треба [зібрати з коду](#збірка-з-коду).
- Встановлений і запущений fail2ban з утилітою `fail2ban-client`.
- Права root: fail2ban не відповідає звичайним користувачам, а його база й логи закриті для читання.

- Необов'язково: база MaxMind GeoLite2 (`.mmdb`), щоб бачити країну кожної адреси. Як її встановити — у розділі [Країни](data.md#як-встановити-базу).

Перевірено з fail2ban 1.1.0. Для версій до 0.11, де `fail2ban-client` не вміє показувати час бану, програма бере список адрес із `status`, а час — із бази; цей шлях на справжньому старому fail2ban не перевірявся.

## Встановлення

Програма — один файл `gof2b`. Скопіюйте його на сервер і зробіть виконуваним:

```bash
scp gof2b user@server:
ssh user@server
chmod +x gof2b
sudo ./gof2b
```

Щоб запускати з будь-якої теки:

```bash
sudo install -m 755 gof2b /usr/local/bin/gof2b
sudo gof2b
```

Перевірити, що встановилось і яка версія: `gof2b version`.

Копіювати програму на свої сервери можна без обмежень. Якщо передаєте її іншим людям, за [ліцензією GPL](license.md) разом із бінарником треба дати й вихідний код.

Нічого більше встановлювати чи налаштовувати не треба: шлях до бази й до логів програма питає в самого fail2ban.

## Перший запуск

```bash
sudo gof2b
```

Відкриється [інтерактивний екран](tui.md). Вийти — клавіша `q`.

Якщо замість екрана з'явилося повідомлення про помилку, дивіться [Проблеми та рішення](troubleshooting.md).

## Термінал

- Інтерактивний екран розрахований на термінал від 80×24. Статистика показує дві панелі поруч, коли ширина від 120 колонок; у вужчому терміналі панелі стають одна під одну.
- Графік малюється символом `█`, тому термінал має працювати в UTF-8. Команда `gof2b stats` малює графік символом `#` і працює в будь-якому терміналі.
- Мишу екран не перехоплює, тож адреси можна виділяти й копіювати як завжди.

## Збірка з коду

Потрібен Go 1.27 або новіший. Збирати можна на будь-якій системі, зокрема на Windows:

```powershell
# Windows PowerShell: бінарник для Linux x86-64
$env:GOOS="linux"; $env:GOARCH="amd64"; $env:CGO_ENABLED="0"
go build -trimpath -ldflags "-s -w" -o gof2b .
```

```bash
# Linux або macOS
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o gof2b .
```

Для сервера на ARM замініть `amd64` на `arm64`.

Якщо Go є на самому сервері, програму можна встановити однією командою, без копіювання файлів:

```bash
go install github.com/m4gur4/gof2b@latest
sudo install -m 755 ~/go/bin/gof2b /usr/local/bin/gof2b
```

Номер версії записано в `version.go`. Під час збірки його можна задати іншим, не змінюючи коду: додайте до `-ldflags` `-X main.version=0.10.1`.

Перевірка коду перед збіркою: `go test ./...`.

---

# Installation and running

**Українською:** [вгорі](#).

## Requirements

- Linux x86-64. For another architecture, [build the program from source](#building-from-source).
- fail2ban installed and running, with its `fail2ban-client` tool.
- Root rights: fail2ban does not answer ordinary users, and its database and logs are closed to them.
- Optional: the MaxMind GeoLite2 database (`.mmdb`), to see the country of every address. How to install it: [Countries](data.md#installing-the-database).

Tested with fail2ban 1.1.0. With versions before 0.11, whose `fail2ban-client` cannot show the time of a ban, the program takes the list of addresses from `status` and the times from the database; this path has not been tried on a real old fail2ban.

## Installation

The program is one file, `gof2b`. Copy it to the server and make it executable:

```bash
scp gof2b user@server:
ssh user@server
chmod +x gof2b
sudo ./gof2b
```

To run it from any folder:

```bash
sudo install -m 755 gof2b /usr/local/bin/gof2b
sudo gof2b
```

To check what is installed and which version: `gof2b version`.

You may copy the program to your own servers without limits. If you give it to other people, the [GPL licence](license.md#license) asks you to give them the source code along with the binary.

Nothing else needs to be installed or configured: the program asks fail2ban itself where its database and logs are.

## First run

```bash
sudo gof2b
```

The [interactive screen](tui.md#interactive-screen) opens. To leave it, press `q`.

If an error message appears instead of the screen, see [Troubleshooting](troubleshooting.md#troubleshooting).

## Terminal

- The interactive screen is made for a terminal of 80×24 or more. The statistics show two panels side by side from a width of 120 columns; in a narrower terminal they stand one above the other.
- The chart is drawn with the `█` character, so the terminal must use UTF-8. The `gof2b stats` command draws its chart with `#` and works in any terminal.
- The screen does not capture the mouse, so addresses can be selected and copied as usual.

## Building from source

Go 1.27 or newer is needed. You can build on any system, Windows included:

```powershell
# Windows PowerShell: a binary for Linux x86-64
$env:GOOS="linux"; $env:GOARCH="amd64"; $env:CGO_ENABLED="0"
go build -trimpath -ldflags "-s -w" -o gof2b .
```

```bash
# Linux or macOS
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o gof2b .
```

For an ARM server replace `amd64` with `arm64`.

If Go is on the server itself, one command installs the program, with nothing to copy:

```bash
go install github.com/m4gur4/gof2b@latest
sudo install -m 755 ~/go/bin/gof2b /usr/local/bin/gof2b
```

The version number is in `version.go`. A build can set another one without changing the code: add `-X main.version=0.10.1` to `-ldflags`.

To test the code before building: `go test ./...`.

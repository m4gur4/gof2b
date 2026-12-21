# Ліцензія

**English:** [below](#license).

gof2b — вільна програма. Автор — Sandy. Її поширюють на умовах **GNU General Public License версії 3 або, на ваш вибір, будь-якої пізнішої версії** (скорочено GPL-3.0-or-later).

Повний текст ліцензії — у файлі `LICENSE` поруч із кодом. Він також вбудований у саму програму:

```bash
gof2b license              # повний текст GPL-3.0
gof2b license --libraries  # ліцензії бібліотек, вбудованих у gof2b
gof2b version              # версія, автор і коротко про ліцензію
```

Програма постачається **без жодних гарантій** у межах, дозволених законом.

## Що це означає для вас

**Користуватися** можна будь-кому, будь-де і без оплати: на власних серверах, на роботі, у клієнтів. Жодних умов для простого використання немає, зокрема не треба нікому показувати код чи свої зміни.

**Змінювати** можна вільно. Поки змінена версія працює лише у вас, ділитися нею не зобов'язані.

**Передавати іншим** — копіювати бінарник колегам, клієнтам, викладати в інтернет — теж можна, оригінал чи змінену версію, безкоштовно чи за гроші. Але разом із програмою треба:

- дати текст ліцензії — він уже вбудований у програму, а в коді лежить у файлі `LICENSE`;
- дати повний вихідний код саме тієї версії, яку передаєте, або письмову пропозицію надати його;
- лишити ту саму ліцензію: змінену версію теж поширюють під GPL, із кодом.

Саме ця умова гарантує, що код gof2b і всіх її похідних лишається відкритим: ніхто не може взяти програму, доробити й поширювати як закриту.

Простіше за все виконати її, виклавши код у публічний репозиторій і давши посилання разом із бінарником.

## Чому «або пізнішої версії»

Так радить сам автор GPL, Free Software Foundation: якщо колись вийде GPL версії 4, програму можна буде поєднувати з кодом під новою версією. Якщо хочете обмежитися саме третьою версією, у заголовках файлів коду треба замінити `GPL-3.0-or-later` на `GPL-3.0-only` і змінити рядок у `gof2b version`.

## Бібліотеки всередині програми

Файл програми містить, крім коду gof2b, сторонні бібліотеки та стандартну бібліотеку мови Go. Усі вони мають дозвільні ліцензії, сумісні з GPL:

| Ліцензія | Бібліотеки |
|---|---|
| BSD-3-Clause | Go, `golang.org/x/sys`, `x/term`, `x/text`, `google/uuid`, `remyoudompheng/bigfft`, `modernc.org/libc`, `mathutil`, `memory`, `sqlite` |
| MIT | `rivo/tview`, `rivo/uniseg`, `mattn/go-runewidth`, `lucasb-eyer/go-colorful`, `dustin/go-humanize` |
| Apache-2.0 | `gdamore/tcell`, `gdamore/encoding` |
| ISC | `oschwald/maxminddb-golang` |

Їхні ліцензії вимагають, щоб разом із програмою передавалися їхні тексти. Вони зібрані у файлі `THIRD_PARTY_LICENSES.txt` і вбудовані в програму: `gof2b license --libraries`.

Рушій SQLite, який читає базу fail2ban, — суспільне надбання (public domain); відповідні пояснення теж є в цьому файлі.

База країн GeoLite2 до програми не входить. Її завантажуєте ви самі, і на неї діє ліцензія MaxMind.

## Для тих, хто змінює код

Кожен файл коду починається з рядків:

```go
// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later
```

Додаючи файл, починайте його так само. Якщо змінюєте чужий файл суттєво, можна дописати свій рядок `Copyright` нижче.

Після додавання чи оновлення бібліотеки оновіть `THIRD_PARTY_LICENSES.txt`:

```bash
go generate
```

Тест `TestThirdPartyLicensesUpToDate` не дасть забути: він падає, якщо якась бібліотека збірки для Linux у файлі відсутня або вказана іншою версією.

---

# License

**Українською:** [вгорі](#).

gof2b is free software. Its author is Sandy. It is distributed under the **GNU General Public License, version 3 or, at your option, any later version** (GPL-3.0-or-later for short).

The full text of the licence is in the `LICENSE` file next to the code. It is also built into the program:

```bash
gof2b license              # the full text of the GPL-3.0
gof2b license --libraries  # the licences of the libraries built into gof2b
gof2b version              # the version, the author and a short licence notice
```

The program comes **with no warranty**, to the extent permitted by law.

## What it means for you

**Using it** is open to anyone, anywhere, at no charge: on your own servers, at work, at your clients'. Plain use comes with no conditions; in particular, you need not show anyone the code or your changes.

**Changing it** is free too. As long as a changed version runs only for you, you need not share it.

**Passing it on** — copying the binary to colleagues or clients, putting it on the internet — is allowed as well, the original or a changed version, free or for money. But along with the program you must:

- give the text of the licence: it is already built into the program, and in the code it is the `LICENSE` file;
- give the full source code of the very version you pass on, or a written offer to provide it;
- keep the same licence: a changed version is passed on under the GPL too, with its code.

This very condition keeps the code of gof2b and of everything derived from it open: no one can take the program, extend it and pass it on as closed software.

The easiest way to meet it is to publish the code in a public repository and give the link along with the binary.

## Why "or any later version"

That is what the author of the GPL, the Free Software Foundation, advises: should a GPL version 4 come out, the program can then be combined with code under the new version. To keep to version 3 alone, replace `GPL-3.0-or-later` with `GPL-3.0-only` in the headers of the code files and change the line in `gof2b version`.

## Libraries inside the program

Besides the code of gof2b, the program file holds third-party libraries and the standard library of the Go language. All of them have permissive licences compatible with the GPL:

| Licence | Libraries |
|---|---|
| BSD-3-Clause | Go, `golang.org/x/sys`, `x/term`, `x/text`, `google/uuid`, `remyoudompheng/bigfft`, `modernc.org/libc`, `mathutil`, `memory`, `sqlite` |
| MIT | `rivo/tview`, `rivo/uniseg`, `mattn/go-runewidth`, `lucasb-eyer/go-colorful`, `dustin/go-humanize` |
| Apache-2.0 | `gdamore/tcell`, `gdamore/encoding` |
| ISC | `oschwald/maxminddb-golang` |

Their licences ask that their texts go along with the program. They are gathered in the `THIRD_PARTY_LICENSES.txt` file and built into the program: `gof2b license --libraries`.

The SQLite engine that reads the fail2ban database is in the public domain; the notes about it are in that file too.

The GeoLite2 country database is not part of the program. You download it yourself, and MaxMind's licence applies to it.

## For those who change the code

Every code file starts with these lines:

```go
// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later
```

When you add a file, start it the same way. When you change someone else's file substantially, you may add a `Copyright` line of your own below.

After adding or updating a library, update `THIRD_PARTY_LICENSES.txt`:

```bash
go generate
```

The `TestThirdPartyLicensesUpToDate` test keeps you from forgetting: it fails when a library of the Linux build is missing from the file or listed with another version.

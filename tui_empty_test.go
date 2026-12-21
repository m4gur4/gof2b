// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"

	"github.com/m4gur4/gof2b/internal/f2b"
)

// pressAround presses every key that moves the selection in the table.
func (term *terminal) pressAround() {
	for _, k := range []tcell.Key{tcell.KeyDown, tcell.KeyUp, tcell.KeyPgDn, tcell.KeyPgUp, tcell.KeyEnd, tcell.KeyHome, tcell.KeyEnter} {
		term.key(k)
	}
	term.typeText("u")
}

// With nothing banned the table holds no bans. tview's Table loops forever on
// Up or Down when no row can be selected, which froze the whole screen on a
// quiet server: every key must still work.
func TestTUINoBans(t *testing.T) {
	now := time.Date(2026, 12, 21, 16, 16, 0, 0, time.Local)
	be := &fakeBackend{jails: []string{"gitea-ssh", "nginx-444-urls", "sshd"}}
	term := startTUI(t, newTUI(be, func() time.Time { return now }, false, 0, &warnSink{}), 120, 30)
	term.waitFor("0 bans in 0 jails", "Banned IPs: 0", "gitea-ssh", "Nothing is banned.")

	term.pressAround()
	term.typeText("2")
	term.waitFor("BANS PER PERIOD")
	term.typeText("1")
	term.key(tcell.KeyTab)
	term.key(tcell.KeyDown)
	term.waitFor("Banned IPs: 0 in gitea-ssh")
	term.key(tcell.KeyTab)
	term.pressAround()
	term.quit()
}

// A jail without bans and a filter without matches empty the table too.
func TestTUIEmptySelection(t *testing.T) {
	now := time.Date(2026, 12, 21, 16, 16, 0, 0, time.Local)
	be := &fakeBackend{
		jails:  []string{"quiet", "sshd"},
		active: []f2b.Ban{{Jail: "sshd", IP: "203.0.113.5", Time: now.Add(-time.Minute), BanTime: 3600}},
	}
	term := startTUI(t, newTUI(be, func() time.Time { return now }, false, 0, &warnSink{}), 120, 30)
	term.waitFor("Banned IPs: 1 ", "203.0.113.5")

	// The jail list: All jails, quiet, sshd.
	term.key(tcell.KeyTab)
	term.key(tcell.KeyDown)
	term.waitFor("Banned IPs: 0 in quiet", "Nothing is banned in quiet.")
	term.key(tcell.KeyTab)
	term.pressAround()
	term.key(tcell.KeyTab)
	term.key(tcell.KeyUp)
	term.key(tcell.KeyTab)
	term.waitFor("Banned IPs: 1 ")

	term.typeText("/")
	term.typeText("198.51")
	term.waitFor("Banned IPs: 0 of 1", "No bans match the filter.")
	term.key(tcell.KeyEnter)
	term.pressAround()
	term.key(tcell.KeyEscape)
	term.waitFor("Banned IPs: 1 ", "203.0.113.5")

	// The selection is still usable after all that.
	term.key(tcell.KeyEnter)
	term.waitFor("203.0.113.5 is banned in 1 jail(s)")
	term.key(tcell.KeyEscape)
	term.quit()
}

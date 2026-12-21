// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"

	"github.com/m4gur4/gof2b/internal/f2b"
)

// styleOf returns the style of the first cell of the first place the screen
// shows the text.
func (term *terminal) styleOf(text string) (tcell.Style, bool) {
	cells, width, height := term.screen.GetContents()
	for y := 0; y < height; y++ {
		line := make([]rune, width)
		for x := 0; x < width; x++ {
			if r := cells[y*width+x].Runes; len(r) > 0 {
				line[x] = r[0]
			} else {
				line[x] = ' '
			}
		}
		if x := strings.Index(string(line), text); x >= 0 {
			// Index counts bytes; the lines here are ASCII up to the text.
			return cells[y*width+len([]rune(string(line)[:x]))].Style, true
		}
	}
	return tcell.StyleDefault, false
}

// waitStyle waits until the text is drawn with the attribute, or without it.
func (term *terminal) waitStyle(text string, attr tcell.AttrMask, want bool) {
	term.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if style, ok := term.styleOf(text); ok {
			_, _, got := style.Decompose()
			if (got&attr != 0) == want {
				return
			}
		}
		if time.Now().After(deadline) {
			term.t.Fatalf("%q never drawn with attribute %v = %v; screen:\n%s", text, attr, want, term.text())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// The pane that takes the arrow keys must stand out: before, the jail list
// and the table looked the same, so it was not clear that Up and Down moved
// the table and not the jails.
func TestTUIPanes(t *testing.T) {
	now := time.Date(2026, 12, 21, 16, 40, 0, 0, time.Local)
	be := &fakeBackend{
		jails:  []string{"gitea-ssh", "nginx-444-urls", "sshd"},
		active: []f2b.Ban{{Jail: "sshd", IP: "192.0.2.1", Time: now.Add(-time.Minute), BanTime: 36000}},
	}
	term := startTUI(t, newTUI(be, func() time.Time { return now }, false, 0, &warnSink{}), 120, 30)
	term.waitFor("Banned IPs: 1 ", "192.0.2.1")

	// The table has the keys: its row reversed, the chosen jail underlined.
	term.waitStyle("192.0.2.1", tcell.AttrReverse, true)
	term.waitStyle("All jails", tcell.AttrReverse, false)
	term.waitStyle("All jails", tcell.AttrUnderline, true)

	// Left goes to the jails, and the arrows move there.
	term.key(tcell.KeyLeft)
	term.waitStyle("All jails", tcell.AttrReverse, true)
	term.waitStyle("192.0.2.1", tcell.AttrReverse, false)
	term.key(tcell.KeyDown)
	term.key(tcell.KeyDown)
	term.key(tcell.KeyDown)
	term.waitFor("Banned IPs: 1 in sshd")

	// Enter on a jail goes on to its bans; Enter there opens the details.
	term.key(tcell.KeyEnter)
	term.waitStyle("192.0.2.1", tcell.AttrReverse, true)
	term.key(tcell.KeyEnter)
	term.waitFor("192.0.2.1 is banned in 1 jail(s)")
	term.key(tcell.KeyEscape)
	term.waitFor("Banned IPs: 1 in sshd")

	// Left, Up to All jails, Right back to the table.
	term.key(tcell.KeyLeft)
	term.key(tcell.KeyHome)
	term.waitFor("Banned IPs: 1 |")
	term.key(tcell.KeyRight)
	term.waitStyle("192.0.2.1", tcell.AttrReverse, true)
	term.quit()
}

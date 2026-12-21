// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"

	"github.com/m4gur4/gof2b/internal/f2b"
)

// The top and the bottom line sit on a coloured bar, the name on its own
// badge, the active tab in gold.
func TestTUIChrome(t *testing.T) {
	be := &fakeBackend{jails: []string{"sshd"}, active: []f2b.Ban{{Jail: "sshd", IP: "192.0.2.1", Time: time.Now(), BanTime: 60}}}
	term := startTUI(t, newTUI(be, time.Now, false, 0, &warnSink{}), 120, 20)
	term.waitFor("Banned IPs: 1 ", "1 bans in 1 jails")

	bg := func(text string) tcell.Color {
		t.Helper()
		style, ok := term.styleOf(text)
		if !ok {
			t.Fatalf("no %q on the screen:\n%s", text, term.text())
		}
		_, b, _ := style.Decompose()
		return b
	}
	gold, green := tcell.GetColor(goldHex), tcell.GetColor(greenHex)
	for text, want := range map[string]tcell.Color{
		"gof2b":     green,    // the name
		"1 Bans":    gold,     // the active tab
		"Stats":     barColor, // another tab
		"bans in 1": barColor, // the information after the tabs
		"details":   barColor, // the bottom line
		"find IP":   barColor,
	} {
		if got := bg(text); got != want {
			t.Errorf("background of %q = %v, want %v", text, got, want)
		}
	}
	// The bars reach the right edge.
	cells, width, height := term.screen.GetContents()
	for _, y := range []int{0, height - 1} {
		if _, b, _ := cells[y*width+width-1].Style.Decompose(); b != barColor {
			t.Errorf("line %d does not end in the bar colour: %v", y, b)
		}
	}

	// A message in the bottom line is a badge that reads on the bar.
	term.typeText("f")
	term.typeText("nonsense")
	term.key(tcell.KeyEnter)
	term.waitFor("nonsense is not an IP address or subnet")
	if got := bg("nonsense is not"); got != tcell.GetColor(redHex) {
		t.Errorf("an error message has background %v", got)
	}
	term.quit()
}

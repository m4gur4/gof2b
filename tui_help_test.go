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

// The help window fits a small terminal: it shrinks, and the arrows scroll it
// instead of closing it.
func TestTUIHelpSmallTerminal(t *testing.T) {
	be := &fakeBackend{jails: []string{"sshd"}, active: []f2b.Ban{{Jail: "sshd", IP: "192.0.2.1", Time: time.Now(), BanTime: 60}}}
	term := startTUI(t, newTUI(be, time.Now, false, 0, &warnSink{}), 100, 16)
	term.waitFor("Banned IPs: 1 ")
	term.typeText("?")
	term.waitFor("by Sandy", "Keys")
	term.dump("help-small")
	if strings.Contains(term.text(), "any other key closes it") {
		t.Fatal("the whole help fits 16 lines? then this test tests nothing")
	}
	for i := 0; i < 30; i++ {
		term.key(tcell.KeyDown)
	}
	term.waitFor("any other key closes it")
	term.typeText("x")
	term.waitFor("Banned IPs: 1 ")
	if strings.Contains(term.text(), "Keys") {
		t.Error("the help did not close")
	}
	term.quit()
}

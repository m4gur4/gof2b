// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"

	"github.com/m4gur4/gof2b/internal/f2b"
)

// fakeBackend is an in-memory fail2ban.
type fakeBackend struct {
	mu       sync.Mutex
	jails    []string
	active   []f2b.Ban
	history  []f2b.Ban
	unbanned []string
	banned   []string // what Ban was asked to ban, "jail ip"

	events   []f2b.Event               // the log; nil means only the bans of history are known
	evidence map[string][]f2b.Evidence // by address
	jailInfo []f2b.JailInfo
	info     f2b.Info
	logPath  string
}

func (f *fakeBackend) Events(since time.Time) ([]f2b.Event, error) {
	var out []f2b.Event
	if f.events == nil {
		for i := len(f.history) - 1; i >= 0; i-- {
			if b := f.history[i]; !b.Time.Before(since) {
				out = append(out, f2b.Event{Kind: f2b.Banned, Time: b.Time, Jail: b.Jail, IP: b.IP})
			}
		}
		sort.SliceStable(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
		return out, nil
	}
	for _, e := range f.events {
		if !e.Time.Before(since) {
			out = append(out, e)
		}
	}
	return out, nil
}

func (f *fakeBackend) HasLog() bool                               { return f.events != nil }
func (f *fakeBackend) Evidence(ip string) ([]f2b.Evidence, error) { return f.evidence[ip], nil }
func (f *fakeBackend) Info() f2b.Info                             { return f.info }
func (f *fakeBackend) LogPath() string                            { return f.logPath }

func (f *fakeBackend) JailInfo() ([]f2b.JailInfo, error) {
	if f.jailInfo != nil {
		return f.jailInfo, nil
	}
	var out []f2b.JailInfo
	for _, j := range f.jails {
		out = append(out, f2b.JailInfo{Name: j})
	}
	return out, nil
}

func (f *fakeBackend) Jails() ([]string, error) { return f.jails, nil }

func (f *fakeBackend) Active() ([]f2b.Ban, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]f2b.Ban(nil), f.active...), nil
}

func (f *fakeBackend) History(since time.Time) ([]f2b.Ban, error) {
	var out []f2b.Ban
	for _, b := range f.history {
		if !b.Time.Before(since) {
			out = append(out, b)
		}
	}
	return out, nil
}

func (f *fakeBackend) HistoryStart() (time.Time, bool) { return time.Time{}, false }
func (f *fakeBackend) Source() string                  { return "test data" }
func (f *fakeBackend) Close() error                    { return nil }

func (f *fakeBackend) Ban(jail, ip string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, b := range f.active {
		if b.Jail == jail && b.IP == ip {
			return f2b.ErrAlreadyBanned
		}
	}
	f.active = append(f.active, f2b.Ban{Jail: jail, IP: ip, Time: time.Now(), BanTime: 600, Count: 1})
	f.banned = append(f.banned, jail+" "+ip)
	return nil
}

func (f *fakeBackend) Unban(jail, ip string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, b := range f.active {
		if b.Jail == jail && b.IP == ip {
			f.active = append(f.active[:i], f.active[i+1:]...)
			f.unbanned = append(f.unbanned, jail+" "+ip)
			return nil
		}
	}
	return f2b.ErrNotBanned
}

// terminal drives a TUI on a simulated screen.
type terminal struct {
	t      *testing.T
	screen tcell.SimulationScreen
	done   chan error
}

func startTUI(t *testing.T, ui *tui, width, height int) *terminal {
	t.Helper()
	screen := tcell.NewSimulationScreen("UTF-8")
	ui.app.SetScreen(screen)
	screen.SetSize(width, height)
	term := &terminal{t: t, screen: screen, done: make(chan error, 1)}
	go func() { term.done <- ui.run() }()
	return term
}

func (term *terminal) text() string {
	cells, width, height := term.screen.GetContents()
	var sb strings.Builder
	for y := 0; y < height; y++ {
		line := make([]rune, 0, width)
		for x := 0; x < width; x++ {
			if r := cells[y*width+x].Runes; len(r) > 0 && r[0] != 0 {
				line = append(line, r[0])
			} else {
				line = append(line, ' ')
			}
		}
		sb.WriteString(strings.TrimRight(string(line), " "))
		sb.WriteByte('\n')
	}
	return sb.String()
}

// waitFor waits until the screen shows all the given texts.
func (term *terminal) waitFor(texts ...string) {
	term.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		screen := term.text()
		missing := ""
		for _, want := range texts {
			if !strings.Contains(screen, want) {
				missing = want
				break
			}
		}
		if missing == "" {
			return
		}
		if time.Now().After(deadline) {
			term.t.Fatalf("screen never showed %q; it shows:\n%s", missing, screen)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (term *terminal) key(k tcell.Key) { term.screen.InjectKey(k, 0, tcell.ModNone) }

func (term *terminal) typeText(s string) {
	for _, r := range s {
		term.screen.InjectKey(tcell.KeyRune, r, tcell.ModNone)
	}
}

// dump saves the screen for a human to look at, if GOF2B_DUMP names a directory.
func (term *terminal) dump(name string) {
	if dir := os.Getenv("GOF2B_DUMP"); dir != "" {
		os.WriteFile(filepath.Join(dir, name+".txt"), []byte(term.text()), 0o644)
	}
}

func (term *terminal) quit() {
	term.t.Helper()
	term.typeText("q")
	select {
	case err := <-term.done:
		if err != nil {
			term.t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		term.t.Fatal("the TUI did not quit on q")
	}
}

func TestTUI(t *testing.T) {
	now := time.Date(2026, 12, 21, 15, 35, 0, 0, time.Local)
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	be := &fakeBackend{
		jails: []string{"apache-auth", "empty-jail", "sshd"},
		active: []f2b.Ban{
			{Jail: "sshd", IP: "203.0.113.5", Time: ago(5 * time.Minute), BanTime: 3600},
			{Jail: "apache-auth", IP: "203.0.113.5", Time: ago(6 * time.Minute), BanTime: 3600},
			{Jail: "sshd", IP: "198.51.100.7", Time: ago(3 * time.Hour), BanTime: 86400},
			{Jail: "apache-auth", IP: "192.0.2.0/24", Time: ago(30 * 24 * time.Hour), BanTime: -1},
		},
	}
	for i := 0; i < 30; i++ {
		be.history = append(be.history, f2b.Ban{Jail: "sshd", IP: fmt.Sprintf("198.51.100.%d", i), Time: ago(time.Duration(i) * 90 * time.Minute)})
	}
	be.history = append(be.history,
		f2b.Ban{Jail: "sshd", IP: "203.0.113.5", Time: ago(5 * time.Minute)},
		f2b.Ban{Jail: "apache-auth", IP: "203.0.113.5", Time: ago(6 * time.Minute)},
		f2b.Ban{Jail: "sshd", IP: "203.0.113.5", Time: ago(40 * time.Hour)},
	)

	ui := newTUI(be, func() time.Time { return now }, false, 0, &warnSink{})
	term := startTUI(t, ui, 120, 34)

	// The bans, newest first, and the jail list with its counts.
	term.waitFor("Banned IPs: 4 ", "sort: newest first", "203.0.113.5", "192.0.2.0/24", "permanent", "All jails", "empty-jail", "4 bans in 2 jails")
	term.dump("1-bans")

	term.typeText("2")
	term.waitFor("BANS PER PERIOD", "BANS PER HOUR", "REPEATEDLY BANNED IPs")
	term.dump("2-stats")
	term.typeText("1")

	// Filter as you type; Esc clears it.
	term.typeText("/")
	term.typeText("198.51")
	term.waitFor("Banned IPs: 1 of 4", "filter: 198.51")
	term.dump("3-filter")
	term.key(tcell.KeyEnter)
	term.key(tcell.KeyEscape)
	term.waitFor("Banned IPs: 4 ")

	term.typeText("s")
	term.waitFor("sort: oldest first")
	term.typeText("ssss")
	term.waitFor("sort: newest first")

	// Selecting a jail narrows the table.
	term.key(tcell.KeyTab)
	term.key(tcell.KeyDown)
	term.waitFor("Banned IPs: 2 in apache-auth")
	term.key(tcell.KeyUp)
	term.key(tcell.KeyTab)
	term.waitFor("Banned IPs: 4 ")

	// Details of the newest ban: its two jails and its three past bans.
	term.key(tcell.KeyEnter)
	term.waitFor("203.0.113.5 is banned in 2 jail(s)", "Ban history, 3 ban(s)")
	term.dump("4-detail")
	term.key(tcell.KeyEscape)
	term.waitFor("Banned IPs: 4 ")

	term.typeText("?")
	term.waitFor(version+"  by Sandy", "Keys")
	term.dump("5-help")
	term.typeText("x")

	// Unban asks first, and Enter alone cancels.
	term.typeText("u")
	term.waitFor("Unban 203.0.113.5?", "Cancel", "All 2 jails", "Only sshd")
	term.dump("6-unban")
	term.key(tcell.KeyEnter)
	term.waitFor("Banned IPs: 4 ")
	if len(be.unbanned) != 0 {
		t.Fatalf("Enter on the unban question unbanned %v", be.unbanned)
	}

	term.typeText("u")
	term.waitFor("Unban 203.0.113.5?")
	term.key(tcell.KeyTab)
	term.key(tcell.KeyEnter)
	term.waitFor("unbanned 203.0.113.5 from", "Banned IPs: 2 ")
	if got := strings.Join(be.unbanned, ", "); got != "sshd 203.0.113.5, apache-auth 203.0.113.5" {
		t.Errorf("unbanned %q", got)
	}
	term.dump("7-after-unban")

	term.quit()
}

// TestTUIRealData draws the screens from the server data in testdata, when it
// is there, for a human to look at (see terminal.dump).
func TestTUIRealData(t *testing.T) {
	db := filepath.Join("testdata", "gof2b", "db_val_lib_f2b", "fail2ban.sqlite3")
	if _, err := os.Stat(db); err != nil {
		t.Skip("no server data in testdata")
	}
	now := time.Date(2026, 12, 21, 15, 35, 0, 0, time.Local)
	clock := func() time.Time { return now }
	warnings := &warnSink{}
	be, err := f2b.Open(f2b.Options{DBPath: db, Logs: []string{filepath.Join("testdata", "gof2b", "log")}, Now: clock, Warn: warnings.add})
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()

	term := startTUI(t, newTUI(be, clock, true, 0, warnings), 130, 40)
	term.waitFor("Banned IPs: 2966", "offline copy")
	term.dump("real-1-bans")
	term.typeText("2")
	term.waitFor("BANS PER PERIOD")
	term.dump("real-2-stats")
	term.typeText("1/35.195.199")
	term.waitFor("Banned IPs: 3 of 2966")
	term.key(tcell.KeyEnter)
	term.key(tcell.KeyEnter)
	term.waitFor("35.195.199.35 is banned in 3 jail(s)", "Why modsecure banned it on 2026-12-21 12:23:05 (ban #1, for 1d00h, 3 failures)", "ModSecurity")
	term.dump("real-3-detail")
	term.typeText("u")
	term.waitFor("This is an offline copy of the data.")
	term.dump("real-4-unban-offline")
	term.key(tcell.KeyEnter)
	term.key(tcell.KeyEscape)
	term.quit()
}

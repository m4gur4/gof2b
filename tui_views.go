// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"fmt"
	"strings"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"github.com/m4gur4/gof2b/internal/f2b"
)

const (
	viewAnalysis = "analysis"
	viewLive     = "live"
	viewDoctor   = "doctor"

	historyMaxAge = time.Minute // how long the whole log, once read, is reused
	liveBacklog   = 64 * 1024   // bytes of the log shown when Live opens
	liveKeep      = 500         // events kept on the Live tab
	liveEvery     = time.Second // how often the log is checked for new lines
)

// history returns the whole fail2ban log, read at most once a minute: the
// details of an address, the analysis and the check-up all need it. Call it
// with beMu held.
func (t *tui) history() ([]f2b.Event, error) {
	if t.events != nil && time.Since(t.eventsAt) < historyMaxAge {
		return t.events, nil
	}
	events, err := t.be.Events(time.Time{})
	if err != nil {
		return nil, err
	}
	t.events, t.eventsAt = events, time.Now()
	return events, nil
}

// forgetHistory makes the next history call read the log again. Call it with
// beMu held.
func (t *tui) forgetHistory() { t.events = nil }

// loadText fills a text view in the background: it shows "Loading" at once,
// runs build off the UI goroutine with the backend to itself, and shows the
// result.
func (t *tui) loadText(view *tview.TextView, what string, build func() (string, error)) {
	view.SetText("\n Loading " + what + " ...").ScrollToBeginning()
	go func() {
		t.beMu.Lock()
		text, err := build()
		t.beMu.Unlock()
		t.app.QueueUpdateDraw(func() {
			if err != nil {
				view.SetText("\n [red]" + tview.Escape(err.Error()) + "[-]")
				return
			}
			view.SetText(indent(text)).ScrollToBeginning()
		})
	}()
}

// showAnalysis opens the Analysis tab, computing it on the first visit and
// again when fresh is set.
func (t *tui) showAnalysis(fresh bool) {
	t.show(viewAnalysis)
	if t.analysisDone && !fresh {
		return
	}
	t.analysisDone = true
	active := append([]f2b.Ban(nil), t.data.active...)
	t.loadText(t.analysisView, "the analysis", func() (string, error) {
		if fresh {
			t.forgetHistory()
		}
		events, err := t.history()
		if err != nil {
			return "", err
		}
		var buf bytes.Buffer
		buildAnalysis(events, active, t.be.HasLog(), t.clock()).render(&buf, tuiMarkup)
		return buf.String(), nil
	})
}

// showDoctor opens the Doctor tab; see showAnalysis.
func (t *tui) showDoctor(fresh bool) {
	t.show(viewDoctor)
	if t.doctorDone && !fresh {
		return
	}
	t.runDoctor(fresh)
}

// runDoctor runs the check-up in the background and shows its result on the
// Doctor tab and its verdict in the tab's name.
func (t *tui) runDoctor(fresh bool) {
	t.doctorDone = true
	active := append([]f2b.Ban(nil), t.data.active...)
	t.loadText(t.doctorView, "the check-up", func() (string, error) {
		if fresh {
			t.forgetHistory()
		}
		events, err := t.history()
		if err != nil {
			return "", err
		}
		jails, err := t.be.JailInfo()
		if err != nil {
			return "", err
		}
		in := doctorInput{Now: t.clock(), Events: events, Active: active, Jails: jails, Info: t.be.Info(), HasLog: t.be.HasLog()}
		if db := geoOf(t.be); db != nil {
			in.GeoBuilt = db.Built()
		}
		findings := runDoctor(in)
		problems, warnings := doctorCounts(findings)
		t.app.QueueUpdate(func() {
			t.doctorIssues = problems + warnings
			t.drawChrome()
		})
		var buf bytes.Buffer
		renderDoctor(&buf, tuiMarkup, findings, in.Now)
		return buf.String(), nil
	})
}

// startLive begins following the fail2ban log; it does so once.
func (t *tui) startLive() {
	if t.liveOn {
		return
	}
	t.liveOn = true
	path := t.be.LogPath()
	if path == "" {
		t.liveNote = "fail2ban does not write a log file gof2b can follow."
		t.drawLive()
		return
	}
	t.liveNote = "following " + path
	tail := f2b.NewTail(path, liveBacklog)
	every := t.liveEvery
	if every <= 0 {
		every = liveEvery
	}
	go func() {
		defer tail.Close()
		ticker := time.NewTicker(every)
		defer ticker.Stop()
		for {
			events, err := tail.Read()
			if len(events) > 0 || err != nil {
				for i := range events {
					if events[i].IP != "" {
						events[i].Country = countryOf(t.be, events[i].IP)
					}
				}
				t.app.QueueUpdateDraw(func() {
					if err != nil {
						t.liveNote = "cannot read the log: " + err.Error()
					}
					t.live = append(t.live, events...)
					if n := len(t.live) - liveKeep; n > 0 {
						t.live = append([]f2b.Event(nil), t.live[n:]...)
					}
					t.drawLive()
				})
			}
			select {
			case <-t.done:
				return
			case <-ticker.C:
			}
		}
	}()
	t.drawLive()
}

// drawLive redraws the Live tab: the newest event on top.
func (t *tui) drawLive() {
	var sb strings.Builder
	shown := "shown"
	if !t.liveAttempts {
		shown = "hidden"
	}
	fmt.Fprintf(&sb, "\n %s | attempts %s ([yellow]a[-] switches)\n\n", tview.Escape(t.liveNote), shown)
	color := map[f2b.EventKind]string{
		f2b.Banned: "[red::b]", f2b.Unbanned: "[green]", f2b.Increased: "[red]", f2b.Restored: "[red]",
		f2b.AlreadyBanned: "[yellow]", f2b.LogError: "[red::b]", f2b.TimingWarning: "[yellow]", f2b.Found: "",
	}
	rows := 0
	for i := len(t.live) - 1; i >= 0; i-- {
		e := t.live[i]
		if e.Kind == f2b.Found && !t.liveAttempts {
			continue
		}
		who := e.IP
		if e.Country != "" {
			who = withCountry(e.IP, e.Country)
		}
		// The label is padded before it is coloured, so that the columns line up.
		label := cut(eventLabel(e), 100)
		if len(label) < 20 {
			label += strings.Repeat(" ", 20-len(label))
		}
		fmt.Fprintf(&sb, " %s  %s%s[-:-:-]  %-20s  %s\n", e.Time.Local().Format("15:04:05"),
			color[e.Kind], tview.Escape(label), tview.Escape(cut(e.Jail, 20)), tview.Escape(who))
		rows++
	}
	if rows == 0 {
		sb.WriteString(" Nothing yet. New bans and attempts appear here as fail2ban logs them.\n")
	}
	t.liveView.SetText(sb.String())
}

// startFind asks for an address and opens everything known about it, banned
// or not.
func (t *tui) startFind() {
	t.typing = true
	t.findBox.SetText("")
	t.bottom.SwitchToPage("find")
	t.app.SetFocus(t.findBox)
}

func (t *tui) endFind(key tcell.Key) {
	text := strings.TrimSpace(t.findBox.GetText())
	t.typing = false
	t.bottom.SwitchToPage("hints")
	t.focusView()
	if key != tcell.KeyEnter || text == "" {
		return
	}
	if _, err := parseTarget(text); err != nil {
		t.status = statusError(text + " is not an IP address or subnet")
		t.drawChrome()
		return
	}
	t.openDetail(text)
}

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

func TestWrapIndent(t *testing.T) {
	for _, c := range []struct {
		text        string
		width, f, r int
		want        []string
	}{
		{"alpha beta gamma delta", 16, 2, 4, []string{"  alpha beta", "    gamma delta"}},
		{"short", 40, 2, 4, []string{"  short"}},
		{"", 40, 2, 4, []string{"  "}},
		// A word longer than a line is cut across lines.
		{"GET /" + strings.Repeat("a", 25) + " HTTP", 20, 2, 4, []string{"  GET", "    /aaaaaaaaaaaaaaa", "    aaaaaaaaaa HTTP"}},
	} {
		got := wrapIndent(c.text, c.width, c.f, c.r)
		if strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("wrapIndent(%q, %d) =\n %q\nwant\n %q", c.text, c.width, got, c.want)
		}
		for _, line := range got {
			if len([]rune(line)) > c.width {
				t.Errorf("line %q is wider than %d", line, c.width)
			}
		}
	}
}

// The details window wraps the log lines to its width, with no sideways
// scrolling, and wraps them again when the terminal is resized.
func TestTUIDetailWraps(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.Local)
	line := "[Tue Dec 22 09:59:57.809680 2026] [:error] [pid 74463:tid 139984635938560] [client 192.0.2.189:26700] " +
		"ModSecurity: Access denied with code 403 (phase 2). Matched phrase at REQUEST_URI. [id \"913100\"] " +
		"[msg \"Found User-Agent associated with security scanner\"] [uri \"/wp-login.php\"] END-OF-LINE"
	be := &fakeBackend{
		jails:    []string{"modsecure"},
		active:   []f2b.Ban{{Jail: "modsecure", IP: "192.0.2.189", Time: now.Add(-time.Minute), BanTime: 600, Count: 1}},
		evidence: map[string][]f2b.Evidence{"192.0.2.189": {{Jail: "modsecure", Time: now.Add(-time.Minute), BanTime: 600, Count: 1, Lines: []string{line}}}},
	}
	term := startTUI(t, newTUI(be, func() time.Time { return now }, false, 0, &warnSink{}), 100, 30)
	term.waitFor("Banned IPs: 1 ")
	term.key(tcell.KeyEnter)
	// The end of the line is on the screen, not off to the right.
	term.waitFor("Why modsecure banned it", "END-OF-LINE", "/wp-login.php")
	term.dump("detail-wrap-100")
	text := term.text()
	if !strings.Contains(text, "\n║   [Tue Dec 22 09:59:57") || !strings.Contains(text, "\n║     ") {
		t.Errorf("the log line is not wrapped with its continuation indented:\n%s", text)
	}

	// Narrower: wrapped again to the new width.
	term.screen.SetSize(70, 30)
	term.screen.PostEvent(tcell.NewEventResize(70, 30))
	// Wait for the window to be drawn anew: its frame then ends at column 70.
	deadline := time.Now().Add(5 * time.Second)
	var rows []string
	for {
		rows = strings.Split(term.text(), "\n")
		if len(rows) > 1 {
			if top := []rune(rows[1]); len(top) == 70 && top[69] == '╗' {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("the window was not drawn anew at width 70:\n%s", term.text())
		}
		time.Sleep(20 * time.Millisecond)
	}
	term.waitFor("END-OF-LINE")
	rows = strings.Split(term.text(), "\n")
	term.dump("detail-wrap-70")
	// Every row of the log line sits inside the frame, and no word is lost.
	// The log line starts with "[Tue" indented by 2 (plus the window's 1);
	// its continuation rows are indented by 4 (plus 1).
	var words []string
	in := false
	for _, row := range rows {
		content := strings.TrimSuffix(strings.TrimPrefix(row, "║"), "║")
		switch {
		case strings.HasPrefix(content, "   [Tue"):
			in = true
		case in && !strings.HasPrefix(content, "     "):
			in = false
		}
		if !in {
			continue
		}
		if r := []rune(row); len(r) != 70 || r[69] != '║' {
			t.Errorf("a row of the log line does not fit the frame: %q", row)
		}
		words = append(words, strings.Fields(content)...)
	}
	if got := strings.Join(words, " "); got != strings.Join(strings.Fields(line), " ") {
		t.Errorf("the log line wrapped at 70 lost words:\n got %q\nwant %q", got, line)
	}
	term.key(tcell.KeyEscape)
	term.quit()
}

// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"

	"github.com/m4gur4/gof2b/internal/f2b"
)

// The addresses fail2ban is told never to ban must not be banned through
// gof2b either: not themselves, and not within a subnet or range.
func TestBanRespectsIgnoreip(t *testing.T) {
	ctx := banContext{
		Own: []netip.Addr{netip.MustParseAddr("198.51.100.10")},
		Resolve: func(host string) ([]netip.Addr, error) {
			if host == "admin.example.com" {
				return []netip.Addr{netip.MustParseAddr("203.0.113.66")}, nil
			}
			return nil, errors.New("no such host")
		},
	}
	// The usual setup: an ignoreip in [DEFAULT] reaches every jail; web adds
	// one subnet of its own; sshd also ignores the server itself.
	defaults := []string{"127.0.0.1/8", "::1", "192.0.2.5"}
	jails := []f2b.JailInfo{
		{Name: "sshd", Ignore: append([]string{"admin.example.com"}, defaults...), IgnoreSelf: true},
		{Name: "web", Ignore: append([]string{"198.51.100.128/25"}, defaults...)},
		{Name: "blacklist", Ignore: append([]string{"broken.example.com"}, defaults...)},
	}
	gather := func(s string) *banInfo { return gatherBanInfo(mustTarget(t, s), nil, nil, jails, nil, ctx) }

	for _, c := range []struct {
		target string
		why    string // in the refusal; "" when it may be banned
	}{
		// An exception of every jail, whatever the form of the target.
		{"192.0.2.5", "ignoreip 192.0.2.5 in blacklist, sshd, web"},
		{"192.0.2.0/24", "ignoreip 192.0.2.5"},
		{"192.0.2.1-192.0.2.9", "ignoreip 192.0.2.5"},
		// An exception of web alone is enough to refuse it everywhere.
		{"198.51.100.200", "ignoreip 198.51.100.128/25 in web"},
		// The /24 holds web's subnet and the server's own address, which sshd
		// ignores (ignoreself).
		{"198.51.100.0/24", "ignoreip 198.51.100.128/25 in web; ignoreself: 198.51.100.10 is an address of this server in sshd"},
		// A host name in sshd's list, resolved.
		{"203.0.113.66", "ignoreip admin.example.com, which is 203.0.113.66 in sshd"},
		// ignoreself alone.
		{"198.51.100.10", "ignoreself: 198.51.100.10 is an address of this server in sshd"},
		// Nothing in the way.
		{"203.0.113.7", ""},
	} {
		in := gather(c.target)
		if c.why == "" {
			if in.Refusal != "" || jailNames(in.freeJails()) != "sshd web blacklist" {
				t.Errorf("%s: refusal %q, jails %q; want every jail offered", c.target, in.Refusal, jailNames(in.freeJails()))
			}
			continue
		}
		if got := strings.Join(in.ignoreLines(), "; "); in.Refusal == "" || !strings.Contains(got, c.why) {
			t.Errorf("%s: refusal %q, exceptions %q; want one naming %q", c.target, in.Refusal, got, c.why)
		}
		var out bytes.Buffer
		in.render(&out, plainMarkup, time.Now(), 0)
		if !strings.Contains(out.String(), "NOT BANNED: it is an exception of fail2ban, which never bans its exceptions:") || !strings.Contains(out.String(), "  "+in.ignoreLines()[0]) {
			t.Errorf("%s: output:\n%s", c.target, out.String())
		}
	}
	// A host name that does not resolve cannot be checked: a warning says so.
	in := gather("203.0.113.7")
	if !strings.Contains(strings.Join(in.Warnings, "\n"), "broken.example.com, which could not be resolved") {
		t.Errorf("no warning about the unresolved host: %q", in.Warnings)
	}
}

func TestTUIBanRespectsIgnoreip(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.Local)
	be := &fakeBackend{
		jails: []string{"sshd", "web"},
		jailInfo: []f2b.JailInfo{
			{Name: "sshd", BanTime: 86400, Ignore: []string{"127.0.0.1/8", "192.0.2.5"},
				IgnoreWhere: map[string]string{"192.0.2.5": "/etc/fail2ban/jail.local, line 3, [DEFAULT]"}},
			{Name: "web", BanTime: 600, Ignore: []string{"127.0.0.1/8", "192.0.2.5", "198.51.100.0/24"},
				IgnoreWhere: map[string]string{"192.0.2.5": "/etc/fail2ban/jail.local, line 3, [DEFAULT]", "198.51.100.0/24": "/etc/fail2ban/jail.d/web.local, line 4, [web]"}},
		},
	}
	term := startTUI(t, newTUI(be, func() time.Time { return now }, false, 0, &warnSink{}), 120, 32)
	term.waitFor("Banned IPs: 0")

	// An exception of web only: refused all the same, no jail offered.
	term.typeText("b")
	term.typeText("198.51.100.7")
	term.key(tcell.KeyEnter)
	term.waitFor("NOT BANNED: it is an exception of fail2ban, which never bans its exceptions:", "ignoreip 198.51.100.0/24 in web — /etc/fail2ban/jail.d/web.local, line 4, [web]")
	term.dump("ban-ignore-1")
	if strings.Contains(term.text(), "Ban it in which jail?") {
		t.Error("a jail is offered for an exception of web")
	}
	term.key(tcell.KeyEnter)

	// An exception of every jail: refused, and no jail is offered.
	term.typeText("b")
	term.typeText("192.0.2.0/28")
	term.key(tcell.KeyEnter)
	term.waitFor("NOT BANNED: it is an exception of fail2ban", "ignoreip 192.0.2.5 in sshd, web — /etc/fail2ban/jail.local, line 3, [DEFAULT]")
	term.dump("ban-ignore-2")
	if strings.Contains(term.text(), "Ban it in which jail?") {
		t.Error("a jail is offered for an exception of every jail")
	}
	term.key(tcell.KeyEnter)
	if len(be.banned) != 0 {
		t.Errorf("banned %v", be.banned)
	}
	term.quit()
}

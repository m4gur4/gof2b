// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package f2b

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The configuration tells where an exception is set, which fail2ban-client
// does not.
func TestJailConfig(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) {
		path := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(path), 0o755)
		if err := os.WriteFile(path, []byte(strings.ReplaceAll(text, "|", "\t")), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// As shipped: jail.conf has [DEFAULT] ignoreip commented out.
	write("jail.conf", `[DEFAULT]
#ignoreip = 127.0.0.1/8 ::1
ignoreself = true
bantime = 10m

[sshd]
port = ssh
`)
	write("jail.local", `[DEFAULT]
# our office and the monitoring host
ignoreip = 127.0.0.1/8 ::1
           192.0.2.5, 192.0.2.64/26   ; office
|          monitor.example.com
bantime = 1h

[sshd]
enabled = true
`)
	write("jail.d/web.local", `[web]
enabled = true
ignoreip = %(known/ignoreip)s
           198.51.100.0/24
`)
	write("jail.d/off.conf", `[DEFAULT]
ignoreself = false
`)
	write("jail.d/zz.local", `[sshd]
ignoreself = true
`)

	c, err := readJailConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	local := filepath.Join(dir, "jail.local")
	web := filepath.Join(dir, "jail.d", "web.local")
	for _, x := range []struct{ jail, entry, want string }{
		{"sshd", "127.0.0.0/8", local + ", line 3, [DEFAULT]"}, // fail2ban shows 127.0.0.1/8 so
		{"sshd", "::1", local + ", line 3, [DEFAULT]"},
		{"sshd", "192.0.2.5", local + ", line 4, [DEFAULT]"},
		{"sshd", "192.0.2.64/26", local + ", line 4, [DEFAULT]"},
		{"sshd", "Monitor.Example.com", local + ", line 5, [DEFAULT]"}, // a continuation indented with a tab
		{"web", "198.51.100.0/24", web + ", line 4, [web]"},
		{"web", "192.0.2.5", local + ", line 4, [DEFAULT]"},
		{"sshd", "198.51.100.0/24", "in none of the jail files of " + dir + ": added at run time, with fail2ban-client set <jail> addignoreip?"},
		{"sshd", "office", "in none of the jail files of " + dir + ": added at run time, with fail2ban-client set <jail> addignoreip?"}, // a comment, not a token
	} {
		if got := c.ignoreipWhere(x.jail, x.entry); got != x.want {
			t.Errorf("ignoreipWhere(%s, %s) = %q\nwant %q", x.jail, x.entry, got, x.want)
		}
	}

	// ignoreself: the jail's own section wins; then the last file read.
	if got, want := c.ignoreselfWhere("sshd"), filepath.Join(dir, "jail.d", "zz.local")+", line 2, [sshd]"; got != want {
		t.Errorf("ignoreself of sshd = %q, want %q", got, want)
	}
	if got, want := c.ignoreselfWhere("web"), filepath.Join(dir, "jail.d", "off.conf")+", line 2, [DEFAULT]"; got != want {
		t.Errorf("ignoreself of web = %q, want %q", got, want)
	}

	// The order fail2ban reads the files in.
	var names []string
	for _, f := range jailFiles(dir) {
		names = append(names, strings.TrimPrefix(f, dir+string(filepath.Separator)))
	}
	if got := strings.Join(names, " "); got != filepath.FromSlash("jail.conf jail.d/off.conf jail.local jail.d/web.local jail.d/zz.local") {
		t.Errorf("file order %q", got)
	}

	if _, err := readJailConfig(filepath.Join(dir, "missing")); err == nil {
		t.Error("no error for a directory without jail files")
	}
	empty := &jailConfig{dir: dir}
	if got := empty.ignoreselfWhere("sshd"); got != "fail2ban's default, set in none of the jail files" {
		t.Errorf("default ignoreself = %q", got)
	}
}

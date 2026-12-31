// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package f2b

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// DefaultConfigDir is where fail2ban keeps its configuration.
const DefaultConfigDir = "/etc/fail2ban"

// configSetting is one value of an option found in fail2ban's jail files.
type configSetting struct {
	value   string // one token of the option's value
	file    string
	line    int
	section string
}

// jailConfig is what gof2b reads from fail2ban's jail files: where ignoreip
// and ignoreself are set. fail2ban-client tells the lists it uses, but not
// where they come from.
type jailConfig struct {
	dir        string
	ignoreip   []configSetting // one per address, subnet or host name
	ignoreself []configSetting
}

// jailFiles lists the jail files in the order fail2ban reads them: a later
// file overrides an earlier one.
func jailFiles(dir string) []string {
	files := []string{filepath.Join(dir, "jail.conf")}
	for _, ext := range []string{".conf", ".local"} {
		if ext == ".local" {
			files = append(files, filepath.Join(dir, "jail.local"))
		}
		matches, _ := filepath.Glob(filepath.Join(dir, "jail.d", "*"+ext))
		sort.Strings(matches)
		files = append(files, matches...)
	}
	return files
}

// readJailConfig reads ignoreip and ignoreself from the jail files of dir.
// Files that cannot be read are skipped; err is set only when none could.
func readJailConfig(dir string) (*jailConfig, error) {
	c := &jailConfig{dir: dir}
	read := 0
	var firstErr error
	for _, f := range jailFiles(dir) {
		if err := c.readFile(f); err != nil {
			if !os.IsNotExist(err) && firstErr == nil {
				firstErr = err
			}
			continue
		}
		read++
	}
	if read == 0 {
		if firstErr == nil {
			firstErr = fmt.Errorf("no jail files in %s", dir)
		}
		return nil, firstErr
	}
	return c, nil
}

// readFile reads one file in fail2ban's ini format: [section] headers,
// "option = value" lines, values continued on indented lines, comments
// starting with # or ;.
func (c *jailConfig) readFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	section, option := "", ""
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		n++
		raw := sc.Text()
		line := strings.TrimSpace(raw)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		// An indented line continues the value of the option above it.
		if raw[0] == ' ' || raw[0] == '\t' {
			if option != "" {
				c.add(option, stripComment(line), path, n, section)
			}
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section, option = strings.TrimSpace(line[1:len(line)-1]), ""
			continue
		}
		i := strings.IndexAny(line, "=:")
		if i < 0 {
			option = ""
			continue
		}
		option = strings.ToLower(strings.TrimSpace(line[:i]))
		c.add(option, stripComment(strings.TrimSpace(line[i+1:])), path, n, section)
	}
	return sc.Err()
}

// stripComment removes an inline comment: a # or ; after a blank.
func stripComment(s string) string {
	for _, mark := range []string{" #", "\t#", " ;", "\t;"} {
		if i := strings.Index(s, mark); i >= 0 {
			s = s[:i]
		}
	}
	return strings.TrimSpace(s)
}

func (c *jailConfig) add(option, value, file string, line int, section string) {
	switch option {
	case "ignoreip":
		for _, tok := range strings.FieldsFunc(value, func(r rune) bool { return r == ' ' || r == ',' || r == '\t' }) {
			if strings.HasPrefix(tok, "%(") {
				continue // a reference to another option, such as %(known/ignoreip)s
			}
			c.ignoreip = append(c.ignoreip, configSetting{tok, file, line, section})
		}
	case "ignoreself":
		if value != "" {
			c.ignoreself = append(c.ignoreself, configSetting{value, file, line, section})
		}
	}
}

// sameEntry compares an entry of ignoreip as fail2ban-client shows it with a
// token of the configuration: fail2ban shows 127.0.0.1/8 as 127.0.0.0/8.
func sameEntry(shown, written string) bool {
	norm := func(s string) string {
		if p, err := netip.ParsePrefix(s); err == nil {
			return p.Masked().String()
		}
		if a, err := netip.ParseAddr(s); err == nil {
			return a.Unmap().String()
		}
		return strings.ToLower(strings.TrimSuffix(s, "."))
	}
	if norm(shown) == norm(written) {
		return true
	}
	// A single address can be written as /32 or /128.
	if p, err := netip.ParsePrefix(written); err == nil && p.IsSingleIP() {
		return norm(shown) == p.Addr().Unmap().String()
	}
	return false
}

// applies reports whether a section of the jail files sets the jail's options.
func applies(section, jail string) bool {
	return section == jail || strings.EqualFold(section, "DEFAULT")
}

func (s configSetting) where() string {
	return fmt.Sprintf("%s, line %d, [%s]", s.file, s.line, s.section)
}

// ignoreipWhere tells where the jail's ignoreip gets the entry: the files,
// lines and sections, the jail's own section before [DEFAULT].
func (c *jailConfig) ignoreipWhere(jail, entry string) string {
	var own, def []string
	for _, s := range c.ignoreip {
		if !applies(s.section, jail) || !sameEntry(entry, s.value) {
			continue
		}
		if s.section == jail {
			own = append(own, s.where())
		} else {
			def = append(def, s.where())
		}
	}
	if where := append(own, def...); len(where) > 0 {
		return strings.Join(where, "; ")
	}
	return "in none of the jail files of " + c.dir + ": added at run time, with fail2ban-client set <jail> addignoreip?"
}

// ignoreselfWhere tells where ignoreself is turned on for the jail, or that
// it is fail2ban's default.
func (c *jailConfig) ignoreselfWhere(jail string) string {
	// The last setting read wins; the jail's own section beats [DEFAULT].
	var last, lastOwn *configSetting
	for i := range c.ignoreself {
		s := &c.ignoreself[i]
		switch {
		case s.section == jail:
			lastOwn = s
		case strings.EqualFold(s.section, "DEFAULT"):
			last = s
		}
	}
	if lastOwn != nil {
		last = lastOwn
	}
	if last == nil {
		return "fail2ban's default, set in none of the jail files"
	}
	return last.where()
}

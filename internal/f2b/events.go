// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package f2b

import (
	"strings"
	"time"
)

// EventKind is what a line of the fail2ban log reports.
type EventKind string

const (
	Found         EventKind = "found"          // the filter matched a line: one failure of an address
	Banned        EventKind = "ban"            // an address was banned
	Unbanned      EventKind = "unban"          // a ban ended or was lifted
	Restored      EventKind = "restore"        // a ban re-applied after fail2ban restarted
	Increased     EventKind = "increase"       // a repeat offender got a longer ban
	AlreadyBanned EventKind = "already-banned" // a banned address reached the ban threshold again
	Rollover      EventKind = "rollover"       // fail2ban reopened its log after rotation
	TimingWarning EventKind = "timing"         // a log entry dated far from the current time
	LogError      EventKind = "error"          // fail2ban reported an error
)

// Event is one line of the fail2ban log that gof2b understands.
type Event struct {
	Kind    EventKind `json:"kind"`
	Time    time.Time `json:"time"`
	Jail    string    `json:"jail,omitempty"`
	IP      string    `json:"ip,omitempty"`
	Text    string    `json:"text,omitempty"` // the message, for warnings and errors
	Country string    `json:"country,omitempty"`
}

const (
	stampLen   = len("2026-12-21 00:31:42,067 ")
	maxTextLen = 400
)

// parseEvent reads one line of fail2ban.log:
//
//	2026-12-21 00:31:42,067 fail2ban.actions        [5821]: NOTICE  [sshd] Ban 192.0.2.7
//
// ok is false for the lines gof2b has no use for. want, if not nil, tells
// which kinds are needed: the others are dropped before their time is parsed.
func parseEvent(line string, loc *time.Location, want func(EventKind) bool) (ev Event, ok bool) {
	if len(line) < stampLen+12 || line[4] != '-' || line[10] != ' ' || line[19] != ',' {
		return ev, false
	}
	sep := strings.Index(line, "]: ")
	if sep < stampLen {
		return ev, false
	}
	component := line[stampLen:sep]
	if i := strings.IndexByte(component, ' '); i >= 0 {
		component = component[:i]
	}
	level, rest, _ := strings.Cut(line[sep+3:], " ")
	rest = strings.TrimLeft(rest, " ")
	if strings.HasPrefix(rest, "[") {
		end := strings.IndexByte(rest, ']')
		if end < 0 {
			return ev, false
		}
		ev.Jail = rest[1:end]
		rest = strings.TrimPrefix(rest[end+1:], " ")
	}

	word := func(s string) string {
		if i := strings.IndexByte(s, ' '); i >= 0 {
			return s[:i]
		}
		return s
	}
	switch {
	case component == "fail2ban.filter" && strings.HasPrefix(rest, "Found "):
		ev.Kind, ev.IP = Found, word(rest[len("Found "):])
	case component == "fail2ban.actions" && strings.HasPrefix(rest, "Ban "):
		ev.Kind, ev.IP = Banned, word(rest[len("Ban "):])
	case component == "fail2ban.actions" && strings.HasPrefix(rest, "Unban "):
		ev.Kind, ev.IP = Unbanned, word(rest[len("Unban "):])
	case component == "fail2ban.actions" && strings.HasPrefix(rest, "Restore Ban "):
		ev.Kind, ev.IP = Restored, word(rest[len("Restore Ban "):])
	case component == "fail2ban.actions" && strings.HasSuffix(rest, " already banned"):
		ev.Kind, ev.IP = AlreadyBanned, word(rest)
	case component == "fail2ban.observer" && strings.HasPrefix(rest, "Increase Ban "):
		ev.Kind, ev.IP = Increased, word(rest[len("Increase Ban "):])
		ev.Text = strings.TrimSpace(strings.TrimPrefix(rest[len("Increase Ban "):], ev.IP))
	case ev.Jail == "" && strings.HasPrefix(rest, "rollover performed"):
		ev.Kind = Rollover
	case level == "WARNING" && strings.HasPrefix(rest, "Detected a log entry"):
		ev.Kind, ev.Text = TimingWarning, rest
	case level == "ERROR" || level == "CRITICAL":
		ev.Kind, ev.Text = LogError, rest
	default:
		return ev, false
	}
	if ev.IP != "" {
		ev.IP = strings.TrimRight(ev.IP, ",")
	}
	if want != nil && !want(ev.Kind) {
		return ev, false
	}
	if len(ev.Text) > maxTextLen {
		ev.Text = ev.Text[:maxTextLen] + "..."
	}
	t, err := time.ParseInLocation(timeLayout, line[:len(timeLayout)], loc)
	if err != nil {
		return ev, false
	}
	ev.Time = t
	return ev, true
}

// scanEvents calls fn for every event of the log file that want accepts.
func scanEvents(path string, loc *time.Location, want func(EventKind) bool, fn func(Event)) error {
	r, err := openLog(path)
	if err != nil {
		return err
	}
	defer r.Close()
	sc := newLineScanner(r)
	for sc.Scan() {
		if ev, ok := parseEvent(sc.Text(), loc, want); ok {
			fn(ev)
		}
	}
	return sc.Err()
}

// Evidence is what the fail2ban database remembers of the last ban of an
// address in one jail: when, for how long, and the log lines that caused it.
type Evidence struct {
	Jail     string    `json:"jail"`
	Time     time.Time `json:"time"`
	BanTime  int64     `json:"bantime_sec,omitempty"`
	Count    int       `json:"bancount,omitempty"` // which ban of this address it was
	Failures int       `json:"failures,omitempty"`
	Lines    []string  `json:"lines"`
}

// JailInfo is the state of one jail.
type JailInfo struct {
	Name  string   `json:"name"`
	Files []string `json:"files"` // the logs, or journal matches, the jail reads
	// BanTime is how long the jail bans, in seconds: -1 is for ever, 0 unknown.
	BanTime int64 `json:"bantime_sec,omitempty"`
	// Ignore is the jail's ignoreip: addresses, subnets and host names fail2ban
	// never bans. IgnoreSelf means the server's own addresses too. Both are
	// unknown, nil and false, when only a copy of the database is at hand.
	Ignore     []string `json:"ignoreip,omitempty"`
	IgnoreSelf bool     `json:"ignoreself,omitempty"`
	// IgnoreWhere tells, for each entry of Ignore, where the jail files set it:
	// "/etc/fail2ban/jail.local, line 12, [DEFAULT]". IgnoreSelfWhere does the
	// same for ignoreself. Both are empty when the files cannot be read.
	IgnoreWhere     map[string]string `json:"-"`
	IgnoreSelfWhere string            `json:"-"`
	// Counters are false when only a copy of the database is at hand.
	Counters        bool `json:"-"`
	CurrentlyFailed int  `json:"currently_failed"`
	TotalFailed     int  `json:"total_failed"`
	CurrentlyBanned int  `json:"currently_banned"`
	TotalBanned     int  `json:"total_banned"`
}

// Info describes the fail2ban installation gof2b reads.
type Info struct {
	Version    string        // of fail2ban; "" when working from a copy
	Offline    bool          // working from a copy of the database
	DBPath     string        // the fail2ban database
	PurgeAge   time.Duration // how long the database keeps bans; 0 if unknown
	LogFiles   []string      // the fail2ban logs gof2b reads, newest first
	Unreadable []string      // logs compressed in a way gof2b cannot read
}

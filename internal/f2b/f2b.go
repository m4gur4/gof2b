// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

// Package f2b reads fail2ban state (active bans, ban history) and unbans IPs.
package f2b

import (
	"errors"
	"time"
)

// Ban is one ban of one IP (or subnet) in one jail.
type Ban struct {
	Jail string    `json:"jail"`
	IP   string    `json:"ip"`
	Time time.Time `json:"time"` // zero if unknown
	// BanTime is the ban length in seconds: -1 is permanent, 0 is unknown.
	BanTime int64 `json:"bantime_sec,omitempty"`
	Count   int   `json:"bancount,omitempty"`
	// Country is the ISO code of the address's country, when a GeoIP
	// database is in use and knows the address.
	Country string `json:"country,omitempty"`
}

// Expires reports when the ban ends. ok is false for permanent bans and for
// bans whose start or length is unknown.
func (b Ban) Expires() (t time.Time, ok bool) {
	if b.BanTime <= 0 || b.Time.IsZero() {
		return time.Time{}, false
	}
	return b.Time.Add(time.Duration(b.BanTime) * time.Second), true
}

// ActiveAt reports whether the ban is still in force at the given moment.
func (b Ban) ActiveAt(now time.Time) bool {
	if b.BanTime < 0 {
		return true
	}
	end, ok := b.Expires()
	return ok && end.After(now)
}

// ErrNotBanned is returned by Unban when the IP was not banned in the jail.
var ErrNotBanned = errors.New("not banned in this jail")

// ErrAlreadyBanned is returned by Ban when the IP was banned in the jail already.
var ErrAlreadyBanned = errors.New("already banned in this jail")

// Backend is a source of fail2ban data. The command line, and later the TUI
// and the HTML report, only talk to this interface.
type Backend interface {
	// Jails lists the jail names.
	Jails() ([]string, error)
	// Active returns the bans currently in force, across all jails.
	Active() ([]Ban, error)
	// History returns the ban events recorded since the given time, newest
	// first. A zero time means everything that is recorded.
	History(since time.Time) ([]Ban, error)
	// HistoryStart reports the moment from which History is complete; ok is
	// false if that is unknown.
	HistoryStart() (t time.Time, ok bool)
	// Events returns what the fail2ban log reports since the given time,
	// oldest first: attempts, bans, unbans, warnings. A zero time means
	// everything. Without the log only the bans are known.
	Events(since time.Time) ([]Event, error)
	// HasLog reports whether Events knows more than the bans.
	HasLog() bool
	// Evidence returns the last ban of the address in each jail, with the
	// log lines that caused it; newest first.
	Evidence(ip string) ([]Evidence, error)
	// JailInfo returns the state of every jail.
	JailInfo() ([]JailInfo, error)
	// Info describes the fail2ban installation.
	Info() Info
	// LogPath is the fail2ban log being written now, or "".
	LogPath() string
	// Unban removes the ban of ip in jail.
	Unban(jail, ip string) error
	// Ban bans ip, an address or a subnet, in jail, for the jail's bantime.
	Ban(jail, ip string) error
	// Source describes where the history comes from, for report headers.
	Source() string
	Close() error
}

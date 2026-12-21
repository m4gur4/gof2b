// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"sort"
	"time"

	"github.com/m4gur4/gof2b/internal/f2b"
)

// A jail that also watches rotated copies of its logs reads a whole day of old
// lines again when the logs rotate, and fail2ban treats them as fresh. In the
// fail2ban log this shows as a burst of attempts within seconds of fail2ban's
// own log rollover, which the same logrotate run causes.
const (
	burstBefore  = 5 * time.Second
	burstAfter   = 90 * time.Second
	burstMin     = 50 // attempts of one jail that make a burst
	burstTimes   = 10 // ... and so many times the jail's usual rate
	burstDaysMin = 2  // bursts on this many days make it a pattern, not a coincidence
	burstWeak    = 3  // attempts that make a burst for a jail already known to have them
)

// burst is one such re-reading by one jail.
type burst struct {
	Jail     string
	At       time.Time // fail2ban's log rollover
	From, To time.Time
	Attempts int
	Bans     int
}

// findBursts looks for bursts of attempts around the log rollovers. events
// must be in time order.
func findBursts(events []f2b.Event) []burst {
	if len(events) == 0 {
		return nil
	}
	total := map[string]int{}
	for _, e := range events {
		if e.Kind == f2b.Found {
			total[e.Jail]++
		}
	}
	span := events[len(events)-1].Time.Sub(events[0].Time)
	if span < time.Hour {
		span = time.Hour
	}
	window := burstBefore + burstAfter

	// Two passes: the first finds the clear bursts; the second, for the jails
	// that have them as a pattern, also takes the weak ones of quieter days.
	var bursts []burst
	clear := map[string]int{}
	for pass := 0; pass < 2; pass++ {
		bursts = scanBursts(events, func(jail string, n int) bool {
			usual := float64(total[jail]-n) * float64(window) / float64(span)
			if n >= burstMin && float64(n) >= burstTimes*usual {
				return true
			}
			return pass == 1 && clear[jail] >= burstDaysMin && n >= burstWeak && float64(n) >= burstTimes*usual
		})
		if pass == 0 {
			for _, b := range bursts {
				clear[b.Jail]++
			}
		}
	}
	sort.Slice(bursts, func(i, j int) bool {
		if !bursts[i].At.Equal(bursts[j].At) {
			return bursts[i].At.Before(bursts[j].At)
		}
		return bursts[i].Jail < bursts[j].Jail
	})
	return bursts
}

// scanBursts collects, around every log rollover, the jails whose number of
// attempts isBurst accepts.
func scanBursts(events []f2b.Event, isBurst func(jail string, attempts int) bool) []burst {
	var bursts []burst
	for _, r := range events {
		if r.Kind != f2b.Rollover {
			continue
		}
		from, to := r.Time.Add(-burstBefore), r.Time.Add(burstAfter)
		lo := sort.Search(len(events), func(i int) bool { return !events[i].Time.Before(from) })
		attempts, bans := map[string]int{}, map[string]int{}
		for _, e := range events[lo:] {
			if e.Time.After(to) {
				break
			}
			switch e.Kind {
			case f2b.Found:
				attempts[e.Jail]++
			case f2b.Banned:
				bans[e.Jail]++
			}
		}
		for jail, n := range attempts {
			if isBurst(jail, n) {
				bursts = append(bursts, burst{Jail: jail, At: r.Time, From: from, To: to, Attempts: n, Bans: bans[jail]})
			}
		}
	}
	return bursts
}

// withoutBursts drops the attempts that belong to bursts: they are old lines
// read again, not new failures. Bans stay: fail2ban did issue them. It
// returns the remaining events and the number dropped.
func withoutBursts(events []f2b.Event, bursts []burst) ([]f2b.Event, int) {
	if len(bursts) == 0 {
		return events, 0
	}
	byJail := map[string][]burst{}
	for _, b := range bursts {
		byJail[b.Jail] = append(byJail[b.Jail], b)
	}
	inBurst := func(e f2b.Event) bool {
		list := byJail[e.Jail]
		i := sort.Search(len(list), func(i int) bool { return !list[i].To.Before(e.Time) })
		return i < len(list) && !e.Time.Before(list[i].From)
	}
	kept := make([]f2b.Event, 0, len(events))
	dropped := 0
	for _, e := range events {
		if (e.Kind == f2b.Found || e.Kind == f2b.AlreadyBanned) && inBurst(e) {
			dropped++
			continue
		}
		kept = append(kept, e)
	}
	return kept, dropped
}

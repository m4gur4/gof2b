// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/m4gur4/gof2b/internal/f2b"
)

// Levels of a doctor finding, worst first.
const (
	levelProblem = "PROBLEM" // fail2ban does something its owner surely does not want
	levelWarning = "WARNING" // worth looking at
	levelInfo    = "INFO"    // good to know
	levelOK      = "OK"      // checked and fine
)

// finding is the result of one check of gof2b doctor.
type finding struct {
	Level  string   `json:"level"`
	Title  string   `json:"title"`
	Detail []string `json:"detail,omitempty"`
	Fix    string   `json:"fix,omitempty"`
}

const (
	oldGeoIP         = 45 * 24 * time.Hour
	manyStillBanned  = 20 // "already banned" events of a jail worth a warning
	doctorDetailRows = 6
)

// rotatedName matches the names logrotate gives to old logs: error.log.1,
// error.log.2.gz, error.log-20261220, error.log.gz.
var rotatedName = regexp.MustCompile(`(\.\d+(\.(gz|bz2|xz|zst))?|-\d{8}(\.(gz|bz2|xz|zst))?|\.(gz|bz2|xz|zst))$`)

// loadDoctor reads what the checks need and runs them.
func loadDoctor(be f2b.Backend, now time.Time) ([]finding, error) {
	active, err := be.Active()
	if err != nil {
		return nil, err
	}
	events, err := be.Events(time.Time{})
	if err != nil {
		return nil, err
	}
	jails, err := be.JailInfo()
	if err != nil {
		return nil, err
	}
	geoBuilt := time.Time{}
	if db := geoOf(be); db != nil {
		geoBuilt = db.Built()
	}
	return runDoctor(doctorInput{
		Now: now, Events: events, Active: active, Jails: jails, Info: be.Info(), HasLog: be.HasLog(), GeoBuilt: geoBuilt,
	}), nil
}

type doctorInput struct {
	Now      time.Time
	Events   []f2b.Event // in time order
	Active   []f2b.Ban
	Jails    []f2b.JailInfo
	Info     f2b.Info
	HasLog   bool
	GeoBuilt time.Time // zero without a GeoIP database
}

func more(lines []string, n int) []string {
	if len(lines) > n {
		return append(lines[:n:n], fmt.Sprintf("... and %d more", len(lines)-n))
	}
	return lines
}

// runDoctor checks a fail2ban installation for the usual troubles. Findings
// come worst first; a check that found nothing reports OK.
func runDoctor(in doctorInput) []finding {
	var out []finding
	add := func(level, title, fix string, detail ...string) {
		out = append(out, finding{Level: level, Title: title, Detail: detail, Fix: fix})
	}

	// 1. Jails that watch rotated copies of their logs.
	var rotated []string
	rotatedJails := map[string]bool{}
	for _, j := range in.Jails {
		var old []string
		for _, f := range j.Files {
			if rotatedName.MatchString(path.Base(strings.ReplaceAll(f, `\`, "/"))) {
				old = append(old, f)
			}
		}
		if len(old) > 0 {
			rotatedJails[j.Name] = true
			rotated = append(rotated, fmt.Sprintf("%s: %d of its %d log files are rotated copies, e.g. %s", j.Name, len(old), len(j.Files), old[0]))
		}
	}
	if len(rotated) > 0 {
		add(levelProblem, "Jails read rotated copies of their logs",
			"Leave only the current logs in the logpath of these jails, then reload each: fail2ban-client reload <jail>.",
			append(more(rotated, doctorDetailRows),
				"When the logs rotate, yesterday's log becomes a new file for such a jail. It reads the whole day again,",
				"and fail2ban counts the old lines as fresh failures: every failure counts twice, bans come hours late.")...)
	} else {
		add(levelOK, "No jail reads rotated copies of its logs", "")
	}

	// 2. Bursts of attempts at log rotation: the same trouble seen in the log.
	// The log keeps them for as long as it is kept, so a burst may be history:
	// a later rotation without one shows that the cause is gone.
	bursts := findBursts(in.Events)
	if len(bursts) > 0 {
		type agg struct {
			days           map[string]bool
			attempts, bans int
			last           time.Time
		}
		byJail := map[string]*agg{}
		for _, b := range bursts {
			a := byJail[b.Jail]
			if a == nil {
				a = &agg{days: map[string]bool{}}
				byJail[b.Jail] = a
			}
			a.days[b.At.Format("2006-01-02")] = true
			a.attempts += b.Attempts
			a.bans += b.Bans
			if b.At.After(a.last) {
				a.last = b.At
			}
		}
		allBans := map[string]int{}
		var rollovers []time.Time
		for _, e := range in.Events {
			switch e.Kind {
			case f2b.Banned:
				allBans[e.Jail]++
			case f2b.Rollover:
				rollovers = append(rollovers, e.Time)
			}
		}
		var lines []string
		pattern, ongoing := false, false
		names := make([]string, 0, len(byJail))
		for n := range byJail {
			names = append(names, n)
		}
		sort.Slice(names, func(i, k int) bool { return byJail[names[i]].bans > byJail[names[k]].bans })
		for _, n := range names {
			a := byJail[n]
			pattern = pattern || len(a.days) >= burstDaysMin
			clean := 0 // rotations since the last burst that went without one
			for _, r := range rollovers {
				if r.After(a.last) {
					clean++
				}
			}
			since := "the last on " + a.last.Local().Format("2006-01-02 15:04")
			if clean > 0 {
				since += fmt.Sprintf(", none at the %d rotation(s) since", clean)
			} else {
				ongoing = true
			}
			lines = append(lines, fmt.Sprintf("%s: on %d day(s), %d old log lines read again, %d of the jail's %d bans (%s) issued in those minutes; %s",
				n, len(a.days), a.attempts, a.bans, allBans[n], share(a.bans, allBans[n]), since))
		}
		lines = more(lines, doctorDetailRows)
		switch {
		case !ongoing:
			add(levelInfo, "Bursts of old log lines after log rotation have stopped",
				"Nothing to do. These past bursts leave this list when the fail2ban log that recorded them is rotated away.", lines...)
		case len(rotated) > 0:
			level := levelWarning
			if pattern {
				level = levelProblem
			}
			add(level, "Bursts of old log lines right after log rotation", "The cause is the finding above: fix the logpath of these jails.", lines...)
		default:
			// No rotated log is watched now, and no rotation has happened
			// since the last burst: fixed just now, or another cause.
			add(levelWarning, "Bursts of old log lines right after log rotation",
				"No jail has a rotated log in its file list now. If the logpath was fixed after the last burst, this is the past: "+
					"the next log rotation without a burst confirms it and ends this warning. "+
					"If nothing was changed, find what rewrites the logs of these jails when they rotate.", lines...)
		}
	} else if in.HasLog {
		add(levelOK, "No bursts of attempts at log rotation", "")
	}
	// 3. fail2ban's own warnings about log entries with odd times.
	type timing struct {
		n    int
		last string
		at   time.Time
	}
	timings := map[string]*timing{}
	for _, e := range in.Events {
		if e.Kind == f2b.TimingWarning {
			t := timings[e.Jail]
			if t == nil {
				t = &timing{}
				timings[e.Jail] = t
			}
			t.n++
			t.last, t.at = e.Text, e.Time
		}
	}
	if len(timings) > 0 {
		var lines []string
		names := make([]string, 0, len(timings))
		for n := range timings {
			names = append(names, n)
		}
		sort.Slice(names, func(i, k int) bool { return timings[names[i]].n > timings[names[k]].n })
		for _, n := range names {
			what := timings[n].last
			if _, rest, ok := strings.Cut(what, "Detected a log entry "); ok {
				what, _, _ = strings.Cut(rest, " in operation mode")
				what = "entries " + what
			}
			lines = append(lines, fmt.Sprintf("%s: %d warning(s), the last on %s: %s", n, timings[n].n, timings[n].at.Local().Format("2006-01-02 15:04"), cut(what, 90)))
		}
		add(levelWarning, "fail2ban met log entries dated far from the current time",
			"fail2ban treats such entries as if they had just happened. Usual causes: the jail re-reads rotated logs, the log is written in another time zone, or with a delay.",
			more(lines, doctorDetailRows)...)
	} else if in.HasLog {
		add(levelOK, "No log entries with odd times", "")
	}

	// 4. Errors fail2ban reported.
	var errs []f2b.Event
	for _, e := range in.Events {
		if e.Kind == f2b.LogError {
			errs = append(errs, e)
		}
	}
	if len(errs) > 0 {
		seen := map[string]bool{}
		var lines []string
		level := levelWarning
		for i := len(errs) - 1; i >= 0 && len(lines) < 4; i-- {
			if msg := cut(errs[i].Text, 110); !seen[msg] {
				seen[msg] = true
				lines = append(lines, fmtTime(errs[i].Time)+"  "+msg)
			}
			if strings.Contains(errs[i].Text, "Failed to execute ban") {
				level = levelProblem
			}
		}
		add(level, fmt.Sprintf("fail2ban logged %d error(s)", len(errs)),
			"Read the fail2ban log around these times. \"Failed to execute ban\" means the firewall command failed and the address is not blocked.", lines...)
	} else if in.HasLog {
		add(levelOK, "No errors in the fail2ban log", "")
	}

	// 5. Banned addresses that keep reaching the ban threshold.
	clean, _ := withoutBursts(in.Events, bursts)
	still := map[string]int{}
	for _, e := range clean {
		if e.Kind == f2b.AlreadyBanned {
			still[e.Jail]++
		}
	}
	var leaky []string
	for jail, n := range still {
		if n >= manyStillBanned {
			leaky = append(leaky, fmt.Sprintf("%s: %d times", jail, n))
		}
	}
	sort.Strings(leaky)
	if len(leaky) > 0 {
		add(levelWarning, "Banned addresses keep producing failures",
			"The ban may not block them: the action covers another port or chain, or the service sits behind a proxy or CDN and the firewall sees the proxy's address.",
			more(leaky, doctorDetailRows)...)
	} else if in.HasLog {
		add(levelOK, "Bans block: banned addresses do not keep failing", "")
	}

	// 6. Jails that never saw a failure.
	found := map[string]bool{}
	for _, e := range in.Events {
		if e.Kind == f2b.Found || e.Kind == f2b.Banned {
			found[e.Jail] = true
		}
	}
	for _, b := range in.Active {
		found[b.Jail] = true // it holds bans, so it has worked
	}
	var idle []string
	for _, j := range in.Jails {
		if !found[j.Name] && (!j.Counters || j.TotalFailed == 0) && (in.HasLog || j.Counters) {
			idle = append(idle, j.Name)
		}
	}
	if len(idle) > 0 {
		add(levelInfo, fmt.Sprintf("%d jail(s) saw no failures at all", len(idle)),
			"Either nothing attacks this way, or the filter does not match the log format. Test a filter with: fail2ban-regex <logfile> /etc/fail2ban/filter.d/<filter>.conf",
			strings.Join(idle, ", "))
	}

	// 7. The database forgets bans sooner than they end.
	var longest int64
	for _, b := range in.Active {
		if b.BanTime > longest {
			longest = b.BanTime
		}
	}
	if in.Info.PurgeAge > 0 && time.Duration(longest)*time.Second > in.Info.PurgeAge {
		add(levelInfo, "The fail2ban database keeps bans for less time than the longest ban lasts",
			"gof2b takes the history from the logs, so it is not affected. To keep more in the database set dbpurgeage in /etc/fail2ban/fail2ban.local.",
			fmt.Sprintf("dbpurgeage is %s, the longest ban in force is %s", fmtDuration(in.Info.PurgeAge), fmtDuration(time.Duration(longest)*time.Second)))
	}

	// 8. What gof2b can read.
	switch {
	case !in.HasLog:
		add(levelWarning, "No fail2ban log to read",
			"gof2b then knows only the bans in the database: no attempts, unbans or warnings. Point it at the log with --logs, or set logtarget to a file in fail2ban.",
			"fail2ban does not write its log to a file gof2b can see")
	case len(in.Info.Unreadable) > 0:
		add(levelWarning, "Some rotated fail2ban logs cannot be read",
			"gof2b reads plain and .gz logs. Make logrotate compress the fail2ban log with gzip.",
			more(append([]string(nil), in.Info.Unreadable...), doctorDetailRows)...)
	default:
		line := fmt.Sprintf("%d log file(s)", len(in.Info.LogFiles))
		if len(in.Events) > 0 {
			line += fmt.Sprintf(", history since %s (%s)", fmtTime(in.Events[0].Time), fmtDuration(in.Now.Sub(in.Events[0].Time)))
		}
		add(levelOK, "The fail2ban log is readable", "", line)
	}

	// 9. A stale country database.
	if !in.GeoBuilt.IsZero() && in.Now.Sub(in.GeoBuilt) > oldGeoIP {
		add(levelInfo, "The GeoIP database is old",
			"Addresses change hands; run geoipupdate, and schedule it weekly.",
			fmt.Sprintf("built %s, %s ago", in.GeoBuilt.Local().Format("2006-01-02"), fmtDuration(in.Now.Sub(in.GeoBuilt))))
	}

	rank := map[string]int{levelProblem: 0, levelWarning: 1, levelInfo: 2, levelOK: 3}
	sort.SliceStable(out, func(i, k int) bool { return rank[out[i].Level] < rank[out[k].Level] })
	return out
}

// doctorCounts returns the numbers of problems and warnings.
func doctorCounts(findings []finding) (problems, warnings int) {
	for _, f := range findings {
		switch f.Level {
		case levelProblem:
			problems++
		case levelWarning:
			warnings++
		}
	}
	return
}

func doctorSummary(findings []finding) string {
	problems, warnings := doctorCounts(findings)
	if problems+warnings == 0 {
		return "no problems found"
	}
	return fmt.Sprintf("%d problem(s), %d warning(s)", problems, warnings)
}

// renderDoctor writes the findings as text.
func renderDoctor(w io.Writer, m markup, findings []finding, now time.Time) {
	fmt.Fprintf(w, "fail2ban check-up as of %s: %s\n", fmtTime(now), doctorSummary(findings))
	style := map[string]string{levelProblem: m.note, levelWarning: m.note, levelInfo: m.head, levelOK: m.bar}
	for _, f := range findings {
		fmt.Fprintf(w, "\n%s%-8s%s %s%s%s\n", style[f.Level], f.Level, m.off, m.head, m.esc(f.Title), m.off)
		// Long lines are wrapped here, under the title: a terminal would
		// wrap them to the left edge, and the TUI would cut them off.
		for _, d := range f.Detail {
			for _, line := range wrap(d, textWidth) {
				fmt.Fprintf(w, "         %s\n", m.esc(line))
			}
		}
		if f.Fix != "" {
			for _, line := range wrap("What to do: "+f.Fix, textWidth) {
				fmt.Fprintf(w, "         %s\n", m.esc(line))
			}
		}
	}
}

func cmdDoctor(args []string) error {
	var o opts
	fs := newFlags("doctor", &o)
	rest, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return fmt.Errorf("%w: doctor takes no arguments, got %q", errUsage, rest[0])
	}
	be, clock, err := o.open(warnToStderr)
	if err != nil {
		return err
	}
	defer be.Close()
	findings, err := loadDoctor(be, clock())
	if err != nil {
		return err
	}
	if o.json {
		if err := printJSON(findings); err != nil {
			return err
		}
	} else {
		renderDoctor(os.Stdout, plainMarkup, findings, clock())
	}
	if problems, warnings := doctorCounts(findings); problems+warnings > 0 {
		return errFindings
	}
	return nil
}

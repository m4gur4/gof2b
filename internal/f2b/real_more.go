// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package f2b

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// fillCounts adds to bans listed by fail2ban-client how many times each
// address has been banned, which only the database knows.
func (r *Real) fillCounts(bans []Ban) {
	if len(bans) == 0 {
		return
	}
	db, err := r.openDB()
	if err != nil || !r.hasBips {
		return
	}
	rows, err := db.Query("SELECT jail, ip, bancount FROM bips")
	if err != nil {
		return
	}
	defer rows.Close()
	counts := map[[2]string]int{}
	for rows.Next() {
		var jail, ip sql.NullString
		var n int
		if rows.Scan(&jail, &ip, &n) == nil {
			counts[[2]string{jail.String, ip.String}] = n
		}
	}
	for i := range bans {
		if bans[i].Count == 0 {
			bans[i].Count = counts[[2]string{bans[i].Jail, bans[i].IP}]
		}
	}
}

// Events returns what the fail2ban log reports since the given time, oldest
// first. Without log files only the bans are known, from the database.
func (r *Real) Events(since time.Time) ([]Event, error) {
	files := r.logs()
	if len(files) == 0 {
		bans, err := r.History(since)
		if err != nil {
			return nil, err
		}
		events := make([]Event, 0, len(bans))
		for i := len(bans) - 1; i >= 0; i-- {
			events = append(events, Event{Kind: Banned, Time: bans[i].Time, Jail: bans[i].Jail, IP: bans[i].IP})
		}
		return events, nil
	}
	var events []Event
	var firstErr error
	read := 0
	// Oldest file first, so that the stable sort keeps the order of the lines.
	for i := len(files) - 1; i >= 0; i-- {
		f := files[i]
		if f.mtime.Before(since) {
			continue
		}
		err := scanEvents(f.path, time.Local, nil, func(ev Event) {
			if !ev.Time.Before(since) {
				events = append(events, ev)
			}
		})
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		read++
	}
	if read == 0 && firstErr != nil {
		return nil, fmt.Errorf("cannot read the fail2ban logs: %w", firstErr)
	}
	sort.SliceStable(events, func(i, j int) bool { return events[i].Time.Before(events[j].Time) })
	return events, nil
}

// HasLog reports whether the fail2ban log is at hand, so that attempts,
// unbans and warnings are known and not only the bans.
func (r *Real) HasLog() bool { return len(r.logs()) > 0 }

// matchLines turns the "matches" of a ban record into log lines. fail2ban
// stores each either as a string or as the pieces of a line.
func matchLines(raw []byte) (lines []string, failures int) {
	var data struct {
		Matches  []json.RawMessage `json:"matches"`
		Failures int               `json:"failures"`
	}
	if json.Unmarshal(raw, &data) != nil {
		return nil, 0
	}
	for _, m := range data.Matches {
		var s string
		if json.Unmarshal(m, &s) == nil {
			lines = append(lines, s)
			continue
		}
		var parts []string
		if json.Unmarshal(m, &parts) == nil {
			lines = append(lines, strings.Join(parts, ""))
		}
	}
	return lines, data.Failures
}

// Evidence returns, for every jail that has banned the address, the last ban
// the database remembers and the log lines that caused it; newest first.
func (r *Real) Evidence(ip string) ([]Evidence, error) {
	db, err := r.openDB()
	if err != nil {
		return nil, err
	}
	var out []Evidence
	seen := map[string]bool{}
	collect := func(query string) error {
		rows, err := db.Query(query, ip)
		if err != nil {
			return fmt.Errorf("database %s: %w", r.dbPath, err)
		}
		defer rows.Close()
		for rows.Next() {
			var jail sql.NullString
			var at, secs, count int64
			var raw []byte
			if err := rows.Scan(&jail, &at, &secs, &count, &raw); err != nil {
				return fmt.Errorf("database %s: %w", r.dbPath, err)
			}
			if seen[jail.String] {
				continue
			}
			seen[jail.String] = true
			if secs < 0 {
				secs = -1
			}
			ev := Evidence{Jail: jail.String, Time: time.Unix(at, 0), BanTime: secs, Count: int(count)}
			ev.Lines, ev.Failures = matchLines(raw)
			out = append(out, ev)
		}
		return rows.Err()
	}
	if r.hasBips {
		if err := collect("SELECT jail, timeofban, bantime, bancount, data FROM bips WHERE ip = ? ORDER BY timeofban DESC"); err != nil {
			return nil, err
		}
	}
	if err := collect("SELECT jail, timeofban, " + r.banCol("bantime") + ", " + r.banCol("bancount") +
		", data FROM bans WHERE ip = ? ORDER BY timeofban DESC"); err != nil {
		return nil, err
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	return out, nil
}

// statusNumber reads a counter such as "Currently failed:\t377" from the
// output of `fail2ban-client status <jail>`.
func statusNumber(out, label string) int {
	for _, line := range strings.Split(out, "\n") {
		if _, rest, found := strings.Cut(line, label); found {
			n, _ := strconv.Atoi(strings.TrimSpace(rest))
			return n
		}
	}
	return 0
}

// statusFiles reads what a jail watches from its status: log files, or the
// journal matches of a systemd jail.
func statusFiles(out string) []string {
	for _, line := range strings.Split(out, "\n") {
		if _, rest, found := strings.Cut(line, "File list:"); found {
			return strings.Fields(rest)
		}
		if _, rest, found := strings.Cut(line, "Journal matches:"); found {
			if rest = strings.TrimSpace(rest); rest != "" {
				return []string{"journal: " + rest}
			}
		}
	}
	return nil
}

// JailInfo returns the state of every jail. From a copy of the database only
// the log files are known.
func (r *Real) JailInfo() ([]JailInfo, error) {
	jails, err := r.Jails()
	if err != nil {
		return nil, err
	}
	var out []JailInfo
	if r.client != "" {
		cfg, cfgErr := readJailConfig(r.confDir)
		for _, name := range jails {
			status, err := r.run("status", name)
			if err != nil {
				return nil, err
			}
			var banTime int64
			if s, err := r.run("get", name, "bantime"); err == nil {
				banTime, _ = strconv.ParseInt(strings.TrimSpace(parseGetValue(s)), 10, 64)
				if banTime < 0 {
					banTime = -1
				}
			}
			var ignore []string
			if s, err := r.run("get", name, "ignoreip"); err == nil {
				ignore = parseIgnoreList(s)
			}
			ignoreSelf := false
			if s, err := r.run("get", name, "ignoreself"); err == nil {
				ignoreSelf = strings.EqualFold(strings.TrimSpace(parseGetValue(s)), "true")
			}
			var where map[string]string
			selfWhere := ""
			if cfgErr == nil {
				where = map[string]string{}
				for _, e := range ignore {
					where[e] = cfg.ignoreipWhere(name, e)
				}
				selfWhere = cfg.ignoreselfWhere(name)
			}
			out = append(out, JailInfo{
				Name:            name,
				BanTime:         banTime,
				Ignore:          ignore,
				IgnoreSelf:      ignoreSelf,
				IgnoreWhere:     where,
				IgnoreSelfWhere: selfWhere,
				Files:           statusFiles(status),
				Counters:        true,
				CurrentlyFailed: statusNumber(status, "Currently failed:"),
				TotalFailed:     statusNumber(status, "Total failed:"),
				CurrentlyBanned: statusNumber(status, "Currently banned:"),
				TotalBanned:     statusNumber(status, "Total banned:"),
			})
		}
		return out, nil
	}
	db, err := r.openDB()
	if err != nil {
		return nil, err
	}
	files := map[string][]string{}
	if rows, err := db.Query("SELECT jail, path FROM logs ORDER BY jail, path"); err == nil {
		defer rows.Close()
		for rows.Next() {
			var jail, path sql.NullString
			if rows.Scan(&jail, &path) == nil && path.Valid {
				files[jail.String] = append(files[jail.String], path.String)
			}
		}
	}
	for _, name := range jails {
		out = append(out, JailInfo{Name: name, Files: files[name]})
	}
	return out, nil
}

// Info describes the installation.
func (r *Real) Info() Info {
	info := Info{Offline: r.client == "", DBPath: r.dbPath}
	if r.client != "" {
		if out, err := r.run("version"); err == nil {
			info.Version = strings.TrimSpace(out)
		}
		if out, err := r.run("get", "dbpurgeage"); err == nil {
			info.PurgeAge, _ = parseSeconds(out)
		}
	}
	for _, f := range r.logs() {
		switch strings.ToLower(filepath.Ext(f.path)) {
		case ".bz2", ".xz", ".zst":
			info.Unreadable = append(info.Unreadable, f.path)
		default:
			info.LogFiles = append(info.LogFiles, f.path)
		}
	}
	return info
}

// LogPath is the fail2ban log being written now, for following it live; ""
// if fail2ban does not log to a file gof2b can see.
func (r *Real) LogPath() string {
	for _, f := range r.logs() {
		switch strings.ToLower(filepath.Ext(f.path)) {
		case ".gz", ".bz2", ".xz", ".zst":
			continue
		}
		return f.path // the newest uncompressed file
	}
	return ""
}

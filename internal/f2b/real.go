// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package f2b

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite" // pure Go, so the Linux binary cross-compiles from Windows
)

// DefaultDB is where fail2ban keeps its database unless configured otherwise.
const DefaultDB = "/var/lib/fail2ban/fail2ban.sqlite3"

// Options configures Open.
type Options struct {
	// ClientPath is the fail2ban-client binary; empty means look in PATH.
	ClientPath string
	// DBPath switches to offline mode: everything is read from this copy of
	// fail2ban.sqlite3 and fail2ban-client is not used. Empty means the live
	// server.
	DBPath string
	// ConfigDir is fail2ban's configuration, read to tell where its exceptions
	// are set; empty means /etc/fail2ban.
	ConfigDir string
	// Logs are fail2ban log files, directories or glob patterns to read the
	// ban history from. Empty means fail2ban's own log target.
	Logs []string
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// Warn receives non-fatal problems; nil discards them.
	Warn func(msg string)
}

// Real talks to a fail2ban installation: fail2ban-client for the live state
// and for unbanning, the log files (or, failing that, the SQLite database)
// for the ban history.
type Real struct {
	client   string // empty in offline mode
	confDir  string
	dbPath   string
	logSpecs []string
	now      func() time.Time
	warn     func(string)

	dbOnce  sync.Once
	db      *sql.DB
	dbErr   error
	banCols map[string]bool
	hasBips bool

	logOnce      sync.Once
	logTargets   []string // logSpecs, or fail2ban's log target
	warnedNoLogs bool
}

// Open connects to fail2ban as described by the options.
func Open(o Options) (*Real, error) {
	r := &Real{dbPath: o.DBPath, logSpecs: o.Logs, now: o.Now, warn: o.Warn, confDir: o.ConfigDir}
	if r.confDir == "" {
		r.confDir = DefaultConfigDir
	}
	if r.now == nil {
		r.now = time.Now
	}
	if r.warn == nil {
		r.warn = func(string) {}
	}
	if o.DBPath != "" {
		if _, err := os.Stat(o.DBPath); err != nil {
			return nil, fmt.Errorf("database: %w", err)
		}
		return r, nil
	}

	r.client = o.ClientPath
	if r.client == "" {
		p, err := exec.LookPath("fail2ban-client")
		if err != nil {
			return nil, errors.New("fail2ban-client not found in PATH: run this on the fail2ban server, or pass --db with a copy of fail2ban.sqlite3")
		}
		r.client = p
	}
	out, err := r.run("get", "dbfile")
	if err != nil {
		return nil, err
	}
	r.dbPath = DefaultDB
	if p := parseGetValue(out); strings.HasPrefix(p, "/") {
		r.dbPath = p
	}
	return r, nil
}

func (r *Real) Close() error {
	if r.db != nil {
		return r.db.Close()
	}
	return nil
}

// run executes fail2ban-client and returns its output.
func (r *Real) run(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, r.client, args...).CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		msg := text
		if msg == "" {
			msg = err.Error()
		}
		if os.Geteuid() > 0 {
			msg += " (fail2ban needs root: run with sudo)"
		}
		return text, fmt.Errorf("fail2ban-client %s: %s", strings.Join(args, " "), msg)
	}
	return text, nil
}

// sqliteDSN builds a read-only URI for a database file.
func sqliteDSN(path string) string {
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	path = filepath.ToSlash(path)
	if !strings.HasPrefix(path, "/") {
		path = "/" + path // C:/dir/file -> /C:/dir/file
	}
	u := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro&_pragma=busy_timeout(5000)"}
	return u.String()
}

func (r *Real) openDB() (*sql.DB, error) {
	r.dbOnce.Do(func() {
		fail := func(err error) {
			if os.Geteuid() > 0 && errors.Is(err, os.ErrPermission) {
				err = fmt.Errorf("%w (run with sudo)", err)
			}
			r.dbErr = fmt.Errorf("database %s: %w", r.dbPath, err)
		}
		f, err := os.Open(r.dbPath)
		if err != nil {
			fail(errors.Unwrap(err))
			return
		}
		f.Close()
		db, err := sql.Open("sqlite", sqliteDSN(r.dbPath))
		if err != nil {
			fail(err)
			return
		}
		cols, err := queryStrings(db, "SELECT name FROM pragma_table_info('bans')")
		if err != nil {
			db.Close()
			fail(err)
			return
		}
		if len(cols) == 0 {
			db.Close()
			fail(errors.New("no bans table: not a fail2ban database"))
			return
		}
		r.banCols = map[string]bool{}
		for _, c := range cols {
			r.banCols[c] = true
		}
		bips, _ := queryStrings(db, "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'bips'")
		r.hasBips = len(bips) > 0
		r.db = db
	})
	return r.db, r.dbErr
}

func queryStrings(db *sql.DB, query string, args ...any) ([]string, error) {
	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s sql.NullString
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		if s.Valid {
			out = append(out, s.String)
		}
	}
	return out, rows.Err()
}

// banCol is a column of the bans table, or 0 where an old fail2ban lacks it.
func (r *Real) banCol(name string) string {
	if r.banCols[name] {
		return "COALESCE(" + name + ", 0)"
	}
	return "0"
}

func (r *Real) queryBans(query string, args ...any) ([]Ban, error) {
	db, err := r.openDB()
	if err != nil {
		return nil, err
	}
	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("database %s: %w", r.dbPath, err)
	}
	defer rows.Close()
	var bans []Ban
	for rows.Next() {
		var (
			jail, ip      sql.NullString
			at, secs, cnt int64
		)
		if err := rows.Scan(&jail, &ip, &at, &secs, &cnt); err != nil {
			return nil, fmt.Errorf("database %s: %w", r.dbPath, err)
		}
		if !ip.Valid {
			continue
		}
		if secs < 0 {
			secs = -1
		}
		bans = append(bans, Ban{Jail: jail.String, IP: ip.String, Time: time.Unix(at, 0), BanTime: secs, Count: int(cnt)})
	}
	return bans, rows.Err()
}

func (r *Real) Jails() ([]string, error) {
	if r.client != "" {
		out, err := r.run("status")
		if err != nil {
			return nil, err
		}
		return parseJailList(out), nil
	}
	db, err := r.openDB()
	if err != nil {
		return nil, err
	}
	jails, err := queryStrings(db, "SELECT name FROM jails WHERE enabled = 1 ORDER BY name")
	if err != nil {
		jails, err = queryStrings(db, "SELECT DISTINCT jail FROM bans ORDER BY jail")
	}
	return jails, err
}

func (r *Real) Active() ([]Ban, error) {
	if r.client == "" {
		return r.activeFromDB()
	}
	jails, err := r.Jails()
	if err != nil {
		return nil, err
	}
	var all []Ban
	for _, jail := range jails {
		bans, err := r.jailBans(jail)
		if err != nil {
			return nil, err
		}
		all = append(all, bans...)
	}
	r.fillCounts(all)
	return all, nil
}

// jailBans asks the running fail2ban for the bans of one jail.
func (r *Real) jailBans(jail string) ([]Ban, error) {
	if out, err := r.run("get", jail, "banip", "--with-time"); err == nil {
		if bans, ok := parseBanIPWithTime(jail, out, time.Local); ok {
			return bans, nil
		}
	}
	// fail2ban before 0.11 has no --with-time: take the IPs from the status
	// and, as far as possible, the times from the database.
	out, err := r.run("status", jail)
	if err != nil {
		return nil, err
	}
	known := map[string]Ban{}
	if _, err := r.openDB(); err == nil {
		rows, err := r.queryBans("SELECT jail, ip, MAX(timeofban), "+r.banCol("bantime")+", "+r.banCol("bancount")+
			" FROM bans WHERE jail = ? GROUP BY ip", jail)
		if err == nil {
			for _, b := range rows {
				known[b.IP] = b
			}
		}
	}
	var bans []Ban
	for _, ip := range parseStatusBanned(out) {
		b, ok := known[ip]
		if !ok {
			b = Ban{Jail: jail, IP: ip}
		}
		bans = append(bans, b)
	}
	return bans, nil
}

// activeFromDB works out the bans in force from a copy of the database.
func (r *Real) activeFromDB() ([]Ban, error) {
	if _, err := r.openDB(); err != nil {
		return nil, err
	}
	var query string
	switch {
	case r.hasBips:
		query = "SELECT jail, ip, timeofban, bantime, bancount FROM bips"
	case r.banCols["bantime"]:
		query = "SELECT jail, ip, timeofban, bantime, " + r.banCol("bancount") + " FROM bans"
	default:
		return nil, errors.New("this database is from a fail2ban too old to record ban lengths: active bans can only be listed on the server")
	}
	now := r.now()
	rows, err := r.queryBans(query+" WHERE bantime < 0 OR timeofban + bantime > ? ORDER BY timeofban DESC", now.Unix())
	if err != nil {
		return nil, err
	}
	seen := map[[2]string]bool{}
	var bans []Ban
	for _, b := range rows {
		key := [2]string{b.Jail, b.IP}
		if seen[key] || b.Time.After(now) {
			continue
		}
		seen[key] = true
		bans = append(bans, b)
	}
	return bans, nil
}

// logs returns the log files holding the ban history, newest first. The
// files are looked up on every call: a long-running program sees them rotate.
func (r *Real) logs() []logFile {
	r.logOnce.Do(func() {
		r.logTargets = r.logSpecs
		if len(r.logTargets) == 0 && r.client != "" {
			if out, err := r.run("get", "logtarget"); err == nil {
				if target := parseGetValue(out); strings.HasPrefix(target, "/") {
					r.logTargets = []string{target}
				}
			}
		}
	})
	files := findLogs(r.logTargets)
	if len(r.logSpecs) > 0 && len(files) == 0 && !r.warnedNoLogs {
		r.warnedNoLogs = true
		r.warn("no log files found in " + strings.Join(r.logSpecs, ", ") + ": taking the history from the database")
	}
	return files
}

func (r *Real) History(since time.Time) ([]Ban, error) {
	files := r.logs()
	if len(files) == 0 {
		var from int64
		if !since.IsZero() {
			from = since.Unix()
		}
		return r.queryBans("SELECT jail, ip, timeofban, "+r.banCol("bantime")+", "+r.banCol("bancount")+
			" FROM bans WHERE timeofban >= ? ORDER BY timeofban DESC", from)
	}
	var bans []Ban
	var firstErr error
	read := 0
	for _, f := range files {
		// A file last written before the period holds nothing from it.
		if f.mtime.Before(since) {
			continue
		}
		err := scanEvents(f.path, time.Local, func(k EventKind) bool { return k == Banned }, func(ev Event) {
			if !ev.Time.Before(since) {
				bans = append(bans, Ban{Jail: ev.Jail, IP: ev.IP, Time: ev.Time})
			}
		})
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			r.warn(err.Error())
			continue
		}
		read++
	}
	if read == 0 && firstErr != nil {
		return nil, fmt.Errorf("cannot read the fail2ban logs: %w", firstErr)
	}
	sort.SliceStable(bans, func(i, j int) bool { return bans[i].Time.After(bans[j].Time) })
	return bans, nil
}

func (r *Real) HistoryStart() (time.Time, bool) {
	if files := r.logs(); len(files) > 0 {
		return firstLogTime(files[len(files)-1].path, time.Local)
	}
	if r.client != "" {
		if out, err := r.run("get", "dbpurgeage"); err == nil {
			if age, ok := parseSeconds(out); ok {
				return r.now().Add(-age), true
			}
		}
	}
	db, err := r.openDB()
	if err != nil {
		return time.Time{}, false
	}
	var first sql.NullInt64
	if err := db.QueryRow("SELECT MIN(timeofban) FROM bans").Scan(&first); err != nil || !first.Valid {
		return time.Time{}, false
	}
	return time.Unix(first.Int64, 0), true
}

func (r *Real) Source() string {
	if files := r.logs(); len(files) > 0 {
		return fmt.Sprintf("%d log file(s), %s ...", len(files), files[0].path)
	}
	return "database " + r.dbPath
}

// Ban bans ip in jail through fail2ban-client. fail2ban answers with the number
// of addresses it banned: 0 means the address was banned already.
func (r *Real) Ban(jail, ip string) error {
	if r.client == "" {
		return errors.New("offline mode (--db): banning needs the live fail2ban server")
	}
	out, err := r.run("set", jail, "banip", ip)
	if err != nil {
		return err
	}
	if strings.TrimSpace(out) == "0" {
		return ErrAlreadyBanned
	}
	return nil
}

func (r *Real) Unban(jail, ip string) error {
	if r.client == "" {
		return errors.New("offline mode (--db): unbanning needs the live fail2ban server")
	}
	out, err := r.run("set", jail, "unbanip", ip)
	if err != nil {
		return err
	}
	if out == "0" {
		return ErrNotBanned
	}
	return nil
}

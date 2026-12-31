// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

// gof2b shows and manages fail2ban bans: an interactive terminal UI and
// plain commands for scripts.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/m4gur4/gof2b/internal/f2b"
)

var usage = versionLine() + ` - view and manage fail2ban bans

Usage:
  gof2b [tui] [--refresh SECONDS]                       interactive screen (the default)
  gof2b list  [--last N | --per-jail N] [--jail NAME]   banned IPs, newest first
  gof2b find  <ip>                                      all about an IP: its bans, why, its history
  gof2b unban <ip> [--jail NAME] [--yes]                unban an IP after showing its bans
  gof2b ban   <ip|subnet|range> [--jail NAME] [--yes]   ban an address, a subnet such as 192.0.2.0/24
                                                        or a range such as 192.0.2.10-192.0.2.40,
                                                        after showing its country; asks for the jail
  gof2b stats                                           bans per period, per jail, per hour
  gof2b report [-o FILE]                                HTML report in one file (default gof2b-report.html)
  gof2b analyze                                         attempts, what bans achieve, repeat offenders, subnets
  gof2b doctor                                          check the fail2ban setup for the usual troubles;
                                                        exit status 3 if it finds problems or warnings
  gof2b version                                         the version, the author and the licence
  gof2b license [--libraries]                           the licence: GNU GPL v3 or later; or the
                                                        licences of the libraries built into gof2b

Common flags:
  --json          machine-readable output (list, find, stats, analyze, doctor)
  --logs PATHS    fail2ban log files, directories or globs, comma-separated
                  (default: fail2ban's log target and its rotated files)
  --client PATH   fail2ban-client binary (default: from PATH)
  --geoip PATH    GeoLite2 .mmdb database for the country of each IP; "off"
                  to go without (default: looked for in /usr/share/GeoIP,
                  /var/lib/GeoIP and /usr/local/share/GeoIP)

Working offline from files copied off a server:
  --db PATH       copy of fail2ban.sqlite3; fail2ban-client is then not used
  --now TIME      pretend it is this moment, "2006-01-02 15:04[:05]"

gof2b is free software under the GNU GPL version 3 or later, with NO WARRANTY.

The environment variables GOF2B_DB, GOF2B_LOGS, GOF2B_NOW and GOF2B_GEOIP set
the defaults of --db, --logs, --now and --geoip. On the server run it as root
(sudo).
`

// errUsage marks a command line mistake: exit status 2.
var errUsage = errors.New("usage error")

// errFindings is how doctor reports that it found problems or warnings: exit
// status 3, with nothing more to print.
var errFindings = errors.New("problems found")

func main() {
	args := os.Args[1:]
	if len(args) > 0 && (args[0] == "--version" || args[0] == "-version") {
		args[0] = "version"
	}
	cmd := "tui"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "tui":
		err = cmdTUI(args)
	case "list":
		err = cmdList(args)
	case "find":
		err = cmdFind(args)
	case "unban":
		err = cmdUnban(args)
	case "ban":
		err = cmdBan(args)
	case "stats":
		err = cmdStats(args)
	case "report":
		err = cmdReport(args)
	case "analyze":
		err = cmdAnalyze(args)
	case "doctor":
		err = cmdDoctor(args)
	case "help":
		fmt.Print(usage)
	case "version":
		cmdVersion()
	case "license":
		err = cmdLicense(args)
	default:
		err = fmt.Errorf("%w: unknown command %q", errUsage, cmd)
	}
	switch {
	case err == nil:
	case errors.Is(err, flag.ErrHelp):
	case errors.Is(err, errFindings):
		os.Exit(3)
	case errors.Is(err, errUsage):
		fmt.Fprintf(os.Stderr, "gof2b: %v\nRun \"gof2b help\" for the usage.\n", err)
		os.Exit(2)
	default:
		fmt.Fprintf(os.Stderr, "gof2b: %v\n", err)
		os.Exit(1)
	}
}

// opts are the flags shared by all commands.
type opts struct {
	db, logs, client, now, geoip string
	json                         bool
}

func newFlags(name string, o *opts) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard) // errors are reported by main
	fs.StringVar(&o.db, "db", os.Getenv("GOF2B_DB"), "")
	fs.StringVar(&o.logs, "logs", os.Getenv("GOF2B_LOGS"), "")
	fs.StringVar(&o.now, "now", os.Getenv("GOF2B_NOW"), "")
	fs.StringVar(&o.client, "client", "", "")
	fs.StringVar(&o.geoip, "geoip", os.Getenv("GOF2B_GEOIP"), "")
	fs.BoolVar(&o.json, "json", false, "")
	return fs
}

// parseFlags parses flags wherever they stand among the arguments and
// returns the remaining positional arguments.
func parseFlags(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				fmt.Print(usage)
				return nil, err
			}
			return nil, fmt.Errorf("%w: %v", errUsage, err)
		}
		if fs.NArg() == 0 {
			return positional, nil
		}
		positional = append(positional, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func warnToStderr(msg string) { fmt.Fprintln(os.Stderr, "gof2b: warning:", msg) }

// open connects to fail2ban. The returned clock tells the moment to treat as
// "now": the real time, or the fixed moment given with --now.
func (o *opts) open(warn func(string)) (f2b.Backend, func() time.Time, error) {
	clock := time.Now
	if o.now != "" {
		var fixed time.Time
		var err error
		for _, layout := range []string{"2006-01-02 15:04:05", "2006-01-02 15:04", "2006-01-02T15:04:05", "2006-01-02T15:04"} {
			if fixed, err = time.ParseInLocation(layout, o.now, time.Local); err == nil {
				break
			}
		}
		if err != nil {
			return nil, nil, fmt.Errorf("%w: --now %q: want \"2006-01-02 15:04:05\"", errUsage, o.now)
		}
		clock = func() time.Time { return fixed }
	}
	var logs []string
	for _, p := range strings.Split(o.logs, ",") {
		if p = strings.TrimSpace(p); p != "" {
			logs = append(logs, p)
		}
	}
	geoDB, err := openGeo(o.geoip)
	if err != nil {
		return nil, nil, err
	}
	be, err := f2b.Open(f2b.Options{ClientPath: o.client, DBPath: o.db, Logs: logs, Now: clock, Warn: warn})
	if err != nil {
		if geoDB != nil {
			geoDB.Close()
		}
		return nil, nil, err
	}
	if geoDB != nil {
		return &geoBackend{Backend: be, db: geoDB}, clock, nil
	}
	return be, clock, nil
}

// target is the IP address or subnet a command was asked about.
type target struct {
	text   string
	addr   netip.Addr // valid if the target is a single address
	prefix netip.Prefix
}

func parseTarget(s string) (target, error) {
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap()
		return target{text: a.String(), addr: a}, nil
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return target{text: p.String(), prefix: p}, nil
	}
	return target{}, fmt.Errorf("%w: %q is not an IP address or subnet", errUsage, s)
}

// match compares the target with the address of a ban. exact means they are
// the same entry; covered means the target is an address inside a banned
// subnet.
func (t target) match(banIP string) (exact, covered bool) {
	if a, err := netip.ParseAddr(banIP); err == nil {
		return t.addr.IsValid() && a.Unmap() == t.addr, false
	}
	if p, err := netip.ParsePrefix(banIP); err == nil {
		if t.addr.IsValid() {
			return false, p.Contains(t.addr)
		}
		return p == t.prefix, false
	}
	return banIP == t.text, false
}

func byTimeDesc(bans []f2b.Ban) {
	sort.SliceStable(bans, func(i, j int) bool { return bans[i].Time.After(bans[j].Time) })
}

func cmdList(args []string) error {
	var o opts
	fs := newFlags("list", &o)
	last := fs.Int("last", 0, "")
	perJail := fs.Int("per-jail", 0, "")
	jail := fs.String("jail", "", "")
	rest, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return fmt.Errorf("%w: list takes no arguments, got %q", errUsage, rest[0])
	}
	if *last < 0 || *perJail < 0 || (*last > 0 && *perJail > 0) {
		return fmt.Errorf("%w: use either --last N or --per-jail N, with N > 0", errUsage)
	}

	be, clock, err := o.open(warnToStderr)
	if err != nil {
		return err
	}
	defer be.Close()
	bans, err := be.Active()
	if err != nil {
		return err
	}
	if *jail != "" {
		kept := bans[:0]
		for _, b := range bans {
			if b.Jail == *jail {
				kept = append(kept, b)
			}
		}
		bans = kept
	}
	total := len(bans)
	jails := map[string]int{}
	for _, b := range bans {
		jails[b.Jail]++
	}

	byTimeDesc(bans)
	switch {
	case *perJail > 0:
		taken := map[string]int{}
		kept := bans[:0]
		for _, b := range bans {
			if taken[b.Jail] < *perJail {
				taken[b.Jail]++
				kept = append(kept, b)
			}
		}
		bans = kept
		sort.SliceStable(bans, func(i, j int) bool { return bans[i].Jail < bans[j].Jail })
	case *last > 0 && len(bans) > *last:
		bans = bans[:*last]
	}

	if o.json {
		return printJSON(bans)
	}
	writeBans(os.Stdout, plainMarkup, bans, clock())
	if len(bans) < total {
		fmt.Printf("\nshowing %d of %d bans in %d jail(s)\n", len(bans), total, len(jails))
	} else {
		fmt.Printf("\n%d bans in %d jail(s)\n", total, len(jails))
	}
	return nil
}

func cmdFind(args []string) error {
	var o opts
	fs := newFlags("find", &o)
	rest, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return fmt.Errorf("%w: find takes one IP address", errUsage)
	}
	t, err := parseTarget(rest[0])
	if err != nil {
		return err
	}
	be, clock, err := o.open(warnToStderr)
	if err != nil {
		return err
	}
	defer be.Close()
	res, err := lookUp(be, t, "")
	if err != nil {
		return err
	}
	if o.json {
		return printJSON(res)
	}
	res.render(os.Stdout, plainMarkup, clock(), 0)
	return nil
}

func cmdUnban(args []string) error {
	var o opts
	fs := newFlags("unban", &o)
	jail := fs.String("jail", "", "")
	yes := fs.Bool("yes", false, "")
	fs.BoolVar(yes, "y", false, "")
	rest, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return fmt.Errorf("%w: unban takes one IP address", errUsage)
	}
	t, err := parseTarget(rest[0])
	if err != nil {
		return err
	}
	be, clock, err := o.open(warnToStderr)
	if err != nil {
		return err
	}
	defer be.Close()
	res, err := lookUp(be, t, *jail)
	if err != nil {
		return err
	}
	res.render(os.Stdout, plainMarkup, clock(), 0)
	fmt.Println()
	if len(res.Exact) == 0 {
		if len(res.Covered) > 0 {
			return fmt.Errorf("%s itself is not banned; to lift a subnet ban, unban the subnet, e.g. gof2b unban %s", t.text, res.Covered[0].IP)
		}
		return fmt.Errorf("nothing to unban")
	}
	if o.db != "" {
		return errors.New("offline mode (--db): unbanning needs the live fail2ban server")
	}

	if !*yes {
		fmt.Printf("Unban %s from %d jail(s)? [y/N] ", t.text, len(res.Exact))
		answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(answer)); a != "y" && a != "yes" {
			return errors.New("cancelled, nothing was changed")
		}
	}
	failed := 0
	for _, b := range res.Exact {
		switch err := be.Unban(b.Jail, b.IP); {
		case err == nil:
			fmt.Printf("unbanned %s from %s\n", b.IP, b.Jail)
		case errors.Is(err, f2b.ErrNotBanned):
			fmt.Printf("%s was no longer banned in %s\n", b.IP, b.Jail)
		default:
			failed++
			fmt.Fprintf(os.Stderr, "gof2b: %s: %v\n", b.Jail, err)
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d unbans failed", failed, len(res.Exact))
	}
	return nil
}

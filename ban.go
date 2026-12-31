// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/m4gur4/gof2b/internal/f2b"
	"github.com/m4gur4/gof2b/internal/geo"
)

// maxBanPrefixes is how many subnets a range may split into. A range that
// needs more is better given as a subnet.
const maxBanPrefixes = 32

// banTarget is what the user asked to ban: an address, a subnet, or a range
// of addresses split into the subnets that cover it exactly.
type banTarget struct {
	Input    string
	Prefixes []netip.Prefix
	Masked   bool // the subnet was written with host bits, which were cleared
}

// single reports whether the target is one address.
func (b banTarget) single() bool {
	return len(b.Prefixes) == 1 && b.Prefixes[0].IsSingleIP()
}

// String is how the target is shown: the address, the subnet, or the range.
func (b banTarget) String() string {
	if len(b.Prefixes) == 1 {
		return entry(b.Prefixes[0])
	}
	return b.Input
}

// entry is how fail2ban is given a prefix: a bare address, or a subnet.
func entry(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// parseBanTarget reads "192.0.2.7", "192.0.2.0/24" or "192.0.2.10-192.0.2.40".
func parseBanTarget(s string) (banTarget, error) {
	s = strings.TrimSpace(s)
	t := banTarget{Input: s}
	if from, to, ok := strings.Cut(s, "-"); ok {
		a, err1 := netip.ParseAddr(strings.TrimSpace(from))
		b, err2 := netip.ParseAddr(strings.TrimSpace(to))
		if err1 != nil || err2 != nil {
			return t, fmt.Errorf("%q is not a range of addresses such as 192.0.2.10-192.0.2.40", s)
		}
		a, b = a.Unmap(), b.Unmap()
		if a.Is4() != b.Is4() {
			return t, fmt.Errorf("%q mixes IPv4 and IPv6", s)
		}
		if b.Less(a) {
			a, b = b, a
		}
		t.Input = a.String() + "-" + b.String()
		prefixes, ok := rangeToPrefixes(a, b, maxBanPrefixes)
		if !ok {
			return t, fmt.Errorf("the range %s splits into more than %d subnets; give a subnet such as %s instead",
				t.Input, maxBanPrefixes, coveringPrefix(a, b))
		}
		t.Prefixes = prefixes
		if len(prefixes) == 1 {
			t.Input = entry(prefixes[0])
		}
		return t, nil
	}
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap()
		t.Prefixes = []netip.Prefix{netip.PrefixFrom(a, a.BitLen())}
		t.Input = a.String()
		return t, nil
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		if p.Addr().Is4In6() {
			p = netip.PrefixFrom(p.Addr().Unmap(), max(p.Bits()-96, 0))
		}
		t.Masked = p.Masked() != p
		p = p.Masked()
		t.Prefixes = []netip.Prefix{p}
		t.Input = entry(p)
		return t, nil
	}
	return t, fmt.Errorf("%q is not an IP address, a subnet such as 192.0.2.0/24, or a range such as 192.0.2.10-192.0.2.40", s)
}

// lastAddr is the last address of a prefix.
func lastAddr(p netip.Prefix) netip.Addr {
	p = p.Masked()
	b := p.Addr().As16()
	offset := 0
	if p.Addr().Is4() {
		offset = 96
	}
	for i := offset + p.Bits(); i < 128; i++ {
		b[i/8] |= 1 << (7 - uint(i%8))
	}
	a := netip.AddrFrom16(b)
	if p.Addr().Is4() {
		return a.Unmap()
	}
	return a
}

// rangeToPrefixes splits a range of addresses into the fewest prefixes that
// cover exactly it; ok is false when that takes more than limit prefixes.
func rangeToPrefixes(from, to netip.Addr, limit int) (out []netip.Prefix, ok bool) {
	for !to.Less(from) {
		bits := from.BitLen()
		for bits > 0 {
			p := netip.PrefixFrom(from, bits-1).Masked()
			if p.Addr() != from || to.Less(lastAddr(p)) {
				break
			}
			bits--
		}
		p := netip.PrefixFrom(from, bits)
		out = append(out, p)
		if len(out) > limit {
			return nil, false
		}
		last := lastAddr(p)
		next := last.Next()
		if !next.IsValid() || last == to {
			break
		}
		from = next
	}
	return out, true
}

// coveringPrefix is the smallest prefix that holds both addresses.
func coveringPrefix(a, b netip.Addr) netip.Prefix {
	for bits := a.BitLen(); bits >= 0; bits-- {
		p := netip.PrefixFrom(a, bits).Masked()
		if p.Contains(b) {
			return p
		}
	}
	return netip.PrefixFrom(a, 0).Masked()
}

// addressCount writes how many addresses the prefixes hold.
func addressCount(prefixes []netip.Prefix) string {
	total := 0.0
	for _, p := range prefixes {
		total += math.Ldexp(1, p.Addr().BitLen()-p.Bits())
	}
	if total == 1 {
		return "1 address"
	}
	if total <= 1<<53 {
		return groupDigits(int(total)) + " addresses"
	}
	return fmt.Sprintf("about 2^%.0f addresses", math.Log2(total))
}

// Special networks: banning them breaks the server or is meaningless.
var refusedNets = []struct {
	net  netip.Prefix
	what string
}{
	{netip.MustParsePrefix("0.0.0.0/8"), "the 0.0.0.0/8 network, which is no real address"},
	{netip.MustParsePrefix("127.0.0.0/8"), "loopback addresses, which the server talks to itself through"},
	{netip.MustParsePrefix("169.254.0.0/16"), "link-local addresses"},
	{netip.MustParsePrefix("224.0.0.0/4"), "multicast addresses"},
	{netip.MustParsePrefix("240.0.0.0/4"), "reserved addresses and the broadcast address"},
	{netip.MustParsePrefix("::/128"), "the unspecified address"},
	{netip.MustParsePrefix("::1/128"), "the loopback address"},
	{netip.MustParsePrefix("fe80::/10"), "link-local addresses"},
	{netip.MustParsePrefix("ff00::/8"), "multicast addresses"},
}

// Private networks: banning them is allowed, with a warning.
var privateNets = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("fc00::/7"),
}

// banInfo is what is known about a target before it is banned.
type banInfo struct {
	Target    banTarget
	Countries []geo.Share // nil without a GeoIP database
	BannedIn  []f2b.Ban   // the target's own entries in force
	Covering  []f2b.Ban   // banned subnets that contain it
	Inside    []f2b.Ban   // other bans in force inside it
	Attempts  int         // in the fail2ban log
	Bans      int
	LastSeen  time.Time
	Jails     []f2b.JailInfo
	Refusal   string // why it must not be banned; "" if it may
	Warnings  []string
	// Ignored holds the jails whose ignoreip or ignoreself covers the target:
	// which exception, and where it is set. Any of them makes the target refused.
	Ignored map[string]ignoreHit
}

// ignoreHit is an exception of a jail that covers the target.
type ignoreHit struct {
	What  string // "ignoreip 192.0.2.0/24", "ignoreself: 192.0.2.10 is an address of this server"
	Where string // "/etc/fail2ban/jail.local, line 12, [DEFAULT]"; "" if unknown
}

// banContext is the machine's side of the safety checks.
type banContext struct {
	SSHClient netip.Addr   // the address of the user's SSH session, if known
	Own       []netip.Addr // the addresses of this server
	// Resolve looks up a host name of an ignoreip list; nil resolves nothing.
	Resolve func(host string) ([]netip.Addr, error)
}

// localBanContext finds the SSH client and the server's own addresses.
func localBanContext() banContext {
	var c banContext
	for _, v := range []string{"SSH_CONNECTION", "SSH_CLIENT"} {
		if f := strings.Fields(os.Getenv(v)); len(f) > 0 {
			if a, err := netip.ParseAddr(f[0]); err == nil {
				c.SSHClient = a.Unmap()
				break
			}
		}
	}
	c.Resolve = func(host string) ([]netip.Addr, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(ipn.IP); ok {
					c.Own = append(c.Own, ip.Unmap())
				}
			}
		}
	}
	return c
}

func overlaps(prefixes []netip.Prefix, n netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Overlaps(n) {
			return true
		}
	}
	return false
}

func containsAddr(prefixes []netip.Prefix, a netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// gatherBanInfo collects what the user should know before banning the target.
func gatherBanInfo(t banTarget, active []f2b.Ban, events []f2b.Event, jails []f2b.JailInfo, db *geo.DB, ctx banContext) *banInfo {
	in := &banInfo{Target: t, Jails: jails}

	// Countries: a share of each, weighted by the size of each prefix.
	if db != nil {
		total := 0.0
		weights := map[string]float64{}
		names := map[string]string{}
		for _, p := range t.Prefixes {
			size := math.Ldexp(1, p.Addr().BitLen()-p.Bits())
			total += size
			for _, s := range db.Breakdown(p) {
				weights[s.Code] += s.Fraction * size
				names[s.Code] = s.Name
			}
		}
		for code, w := range weights {
			in.Countries = append(in.Countries, geo.Share{Code: code, Name: names[code], Fraction: w / total})
		}
		sort.Slice(in.Countries, func(i, j int) bool { return lessShare(in.Countries[i], in.Countries[j]) })
	}

	// Bans in force: of the target itself, around it, inside it.
	own := map[string]bool{}
	for _, p := range t.Prefixes {
		own[entry(p)] = true
	}
	for _, b := range active {
		switch {
		case own[b.IP]:
			in.BannedIn = append(in.BannedIn, b)
			continue
		}
		if p, err := netip.ParsePrefix(b.IP); err == nil {
			p = p.Masked()
			covers := true
			for _, q := range t.Prefixes {
				covers = covers && p.Bits() <= q.Bits() && p.Contains(q.Addr())
			}
			if covers {
				in.Covering = append(in.Covering, b)
				continue
			}
			if overlaps(t.Prefixes, p) {
				in.Inside = append(in.Inside, b)
			}
		} else if a, err := netip.ParseAddr(b.IP); err == nil && containsAddr(t.Prefixes, a.Unmap()) {
			in.Inside = append(in.Inside, b)
		}
	}

	// The fail2ban log.
	for _, e := range events {
		if e.IP == "" {
			continue
		}
		a, err := netip.ParseAddr(e.IP)
		if err != nil || !containsAddr(t.Prefixes, a.Unmap()) {
			continue
		}
		switch e.Kind {
		case f2b.Found:
			in.Attempts++
		case f2b.Banned:
			in.Bans++
		default:
			continue
		}
		if e.Time.After(in.LastSeen) {
			in.LastSeen = e.Time
		}
	}

	// Safety.
	for _, p := range t.Prefixes {
		if (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 16) {
			in.Refusal = fmt.Sprintf("%s is far too large: it would block %s, a large part of the internet", entry(p), addressCount([]netip.Prefix{p}))
		}
	}
	if in.Refusal == "" {
		for _, r := range refusedNets {
			if overlaps(t.Prefixes, r.net) {
				in.Refusal = "it contains " + r.what + "; fail2ban must not ban them"
				break
			}
		}
	}
	if ctx.SSHClient.IsValid() && containsAddr(t.Prefixes, ctx.SSHClient) {
		in.Warnings = append(in.Warnings, fmt.Sprintf("it contains %s, the address of your SSH session: you would lock yourself out", ctx.SSHClient))
	}
	for _, a := range ctx.Own {
		if containsAddr(t.Prefixes, a) && !a.IsLoopback() && !a.IsLinkLocalUnicast() {
			in.Warnings = append(in.Warnings, fmt.Sprintf("it contains %s, an address of this server", a))
		}
	}
	for _, n := range privateNets {
		if overlaps(t.Prefixes, n) {
			in.Warnings = append(in.Warnings, "it is in a private network ("+n.String()+"): banning it can cut off machines of your own network")
			break
		}
	}
	for _, p := range t.Prefixes {
		if (p.Addr().Is4() && p.Bits() < 16) || (p.Addr().Is6() && p.Bits() < 48) {
			in.Warnings = append(in.Warnings, fmt.Sprintf("%s is a large range: %s", entry(p), addressCount([]netip.Prefix{p})))
		}
	}
	if t.Masked {
		in.Warnings = append(in.Warnings, fmt.Sprintf("%q has host bits set; the subnet is %s", strings.TrimSpace(t.Input), entry(t.Prefixes[0])))
	}

	// The exceptions of fail2ban: no jail may ban what its ignoreip covers.
	in.Ignored = map[string]ignoreHit{}
	resolved := map[string][]netip.Addr{}
	unresolved := map[string]bool{}
	for _, j := range jails {
		if hit, ok := ignoredBy(j, t.Prefixes, ctx, resolved, unresolved); ok {
			in.Ignored[j.Name] = hit
		}
	}
	hosts := make([]string, 0, len(unresolved))
	for h := range unresolved {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	for _, h := range hosts {
		in.Warnings = append(in.Warnings, fmt.Sprintf("the ignoreip of fail2ban names %s, which could not be resolved: it may cover the target", h))
	}
	// An exception of any jail is refused outright: banning it in another jail
	// would still shut out an address that was meant never to be banned.
	if in.Refusal == "" && len(in.Ignored) > 0 {
		in.Refusal = "it is an exception of fail2ban, which never bans its exceptions:"
	}
	return in
}

// ignoredBy tells which exception of the jail covers any address of the
// prefixes, and where it is set; ok is false when none does. Host names are
// resolved once, through the caches.
func ignoredBy(j f2b.JailInfo, prefixes []netip.Prefix, ctx banContext, resolved map[string][]netip.Addr, unresolved map[string]bool) (hit ignoreHit, ok bool) {
	ip := func(what, e string) (ignoreHit, bool) {
		return ignoreHit{What: what, Where: j.IgnoreWhere[e]}, true
	}
	for _, e := range j.Ignore {
		if p, err := netip.ParsePrefix(e); err == nil {
			p = p.Masked()
			if p.Addr().Is4In6() {
				p = netip.PrefixFrom(p.Addr().Unmap(), max(p.Bits()-96, 0))
			}
			if overlaps(prefixes, p) {
				return ip("ignoreip "+e, e)
			}
			continue
		}
		if a, err := netip.ParseAddr(e); err == nil {
			if containsAddr(prefixes, a.Unmap()) {
				return ip("ignoreip "+e, e)
			}
			continue
		}
		// A host name: fail2ban resolves it, so must we.
		addrs, ok := resolved[e]
		if !ok && !unresolved[e] {
			var err error
			if ctx.Resolve != nil {
				addrs, err = ctx.Resolve(e)
			}
			if ctx.Resolve == nil || err != nil || len(addrs) == 0 {
				unresolved[e] = true
			} else {
				resolved[e] = addrs
			}
		}
		for _, a := range addrs {
			if containsAddr(prefixes, a.Unmap()) {
				return ip(fmt.Sprintf("ignoreip %s, which is %s", e, a.Unmap()), e)
			}
		}
	}
	if j.IgnoreSelf {
		for _, a := range ctx.Own {
			if containsAddr(prefixes, a) {
				return ignoreHit{What: fmt.Sprintf("ignoreself: %s is an address of this server", a), Where: j.IgnoreSelfWhere}, true
			}
		}
	}
	return ignoreHit{}, false
}

// ignoreLines name the exceptions that cover the target and where each is
// set, the jails of one exception together: "ignoreip 192.0.2.5 in sshd, web
// — /etc/fail2ban/jail.local, line 12, [DEFAULT]".
func (in *banInfo) ignoreLines() []string {
	by := map[ignoreHit][]string{}
	for jail, hit := range in.Ignored {
		by[hit] = append(by[hit], jail)
	}
	var lines []string
	for hit, jails := range by {
		sort.Strings(jails)
		line := hit.What + " in " + strings.Join(jails, ", ")
		if hit.Where != "" {
			line += " — " + hit.Where
		}
		lines = append(lines, line)
	}
	sort.Strings(lines)
	return lines
}

// lessShare orders countries by their share, the largest first; the unknown
// part goes after the countries of the same share.
func lessShare(a, b geo.Share) bool {
	if math.Abs(a.Fraction-b.Fraction) > 1e-9 {
		return a.Fraction > b.Fraction
	}
	if (a.Code == "") != (b.Code == "") {
		return b.Code == ""
	}
	return a.Code < b.Code
}

// bannedJails are the jails where every prefix of the target is banned already.
func (in *banInfo) bannedJails() map[string]bool {
	count := map[string]int{}
	for _, b := range in.BannedIn {
		count[b.Jail]++
	}
	out := map[string]bool{}
	for j, n := range count {
		if n >= len(in.Target.Prefixes) {
			out[j] = true
		}
	}
	return out
}

// freeJails are the jails the target can still be banned in: not banned there
// already. (An exception of any jail is refused before a jail is chosen.)
func (in *banInfo) freeJails() []f2b.JailInfo {
	banned := in.bannedJails()
	var out []f2b.JailInfo
	for _, j := range in.Jails {
		if !banned[j.Name] {
			out = append(out, j)
		}
	}
	return out
}

// fmtBanTime writes a jail's bantime: "for 1d00h", "for ever".
func fmtBanTime(secs int64) string {
	switch {
	case secs < 0:
		return "for ever"
	case secs == 0:
		return "for its bantime"
	}
	return "for " + fmtDuration(time.Duration(secs)*time.Second)
}

func (in *banInfo) render(w io.Writer, m markup, now time.Time, width int) {
	para := func(style, text string) {
		lines := []string{text}
		if width > 0 {
			lines = wrapIndent(text, width, 0, 2)
		}
		for _, l := range lines {
			fmt.Fprintf(w, "%s%s%s\n", style, m.esc(l), offIf(style, m))
		}
	}
	t := in.Target
	head := fmt.Sprintf("%s: %s", t, addressCount(t.Prefixes))
	if len(t.Prefixes) > 1 {
		parts := make([]string, len(t.Prefixes))
		for i, p := range t.Prefixes {
			parts[i] = entry(p)
		}
		head += fmt.Sprintf(", banned as %d subnets: %s", len(parts), strings.Join(parts, " "))
	}
	para(m.head, head)

	switch {
	case in.Countries == nil:
	case len(in.Countries) == 1 && in.Countries[0].Code != "":
		para("", "Country: "+countryLabel(in.Countries[0]))
	default:
		var parts []string
		for i, s := range in.Countries {
			if i == 5 {
				parts = append(parts, fmt.Sprintf("%d more", len(in.Countries)-i))
				break
			}
			parts = append(parts, fmt.Sprintf("%s %s", countryLabel(s), percent(s.Fraction)))
		}
		para("", "Countries: "+strings.Join(parts, ", "))
	}

	for _, b := range in.BannedIn {
		para("", fmt.Sprintf("Already banned: %s in %s since %s, expires %s", b.IP, b.Jail, fmtTime(b.Time), fmtExpiry(b, now)))
	}
	for _, b := range in.Covering {
		para("", fmt.Sprintf("Inside a banned subnet: %s in %s, expires %s", b.IP, b.Jail, fmtExpiry(b, now)))
	}
	if n := len(in.Inside); n > 0 {
		jails := map[string]bool{}
		for _, b := range in.Inside {
			jails[b.Jail] = true
		}
		names := make([]string, 0, len(jails))
		for j := range jails {
			names = append(names, j)
		}
		sort.Strings(names)
		para("", fmt.Sprintf("Banned now inside it: %d entr%s in %s", n, map[bool]string{true: "y", false: "ies"}[n == 1], strings.Join(names, ", ")))
	}
	if in.Attempts+in.Bans > 0 {
		para("", fmt.Sprintf("In the fail2ban log: %d attempt(s), %d ban(s), last seen %s", in.Attempts, in.Bans, fmtTime(in.LastSeen)))
	} else {
		para("", "Not seen in the fail2ban log.")
	}
	for _, wn := range in.Warnings {
		para(m.note, "WARNING: "+wn)
	}
	if in.Refusal != "" {
		para(m.note, "NOT BANNED: "+in.Refusal)
		for _, l := range in.ignoreLines() {
			lines := []string{"  " + l}
			if width > 0 {
				lines = wrapIndent(l, width, 2, 4)
			}
			for _, part := range lines {
				fmt.Fprintf(w, "%s%s%s\n", m.note, m.esc(part), m.off)
			}
		}
	}
}

// offIf ends a style only when one was started.
func offIf(style string, m markup) string {
	if style == "" {
		return ""
	}
	return m.off
}

func countryLabel(s geo.Share) string {
	switch {
	case s.Code == "":
		return "unknown"
	case s.Name != "":
		return s.Code + " " + s.Name
	}
	return s.Code
}

// percent writes a fraction: "92%", "<1%".
func percent(f float64) string {
	switch p := f * 100; {
	case p > 0 && p < 1:
		return "<1%"
	case p > 99 && p < 100:
		return ">99%"
	default:
		return strconv.Itoa(int(math.Round(p))) + "%"
	}
}

// jailChoice describes a jail in the list to choose from.
func jailChoice(j f2b.JailInfo, active []f2b.Ban) string {
	n := 0
	for _, b := range active {
		if b.Jail == j.Name {
			n++
		}
	}
	return fmt.Sprintf("bans %s, %d banned now", fmtBanTime(j.BanTime), n)
}

// loadBanInfo reads what gatherBanInfo needs from the backend.
func loadBanInfo(be f2b.Backend, t banTarget) (*banInfo, []f2b.Ban, error) {
	active, err := be.Active()
	if err != nil {
		return nil, nil, err
	}
	jails, err := be.JailInfo()
	if err != nil {
		return nil, nil, err
	}
	events, err := be.Events(time.Time{})
	if err != nil {
		events = nil // the log is good to have, not needed to ban
	}
	return gatherBanInfo(t, active, events, jails, geoOf(be), localBanContext()), active, nil
}

func cmdBan(args []string) error {
	var o opts
	fs := newFlags("ban", &o)
	jail := fs.String("jail", "", "")
	yes := fs.Bool("yes", false, "")
	fs.BoolVar(yes, "y", false, "")
	rest, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return fmt.Errorf("%w: ban takes one address, subnet or range", errUsage)
	}
	t, err := parseBanTarget(rest[0])
	if err != nil {
		return fmt.Errorf("%w: %v", errUsage, err)
	}
	if *yes && *jail == "" {
		return fmt.Errorf("%w: --yes needs --jail", errUsage)
	}
	be, clock, err := o.open(warnToStderr)
	if err != nil {
		return err
	}
	defer be.Close()
	in, active, err := loadBanInfo(be, t)
	if err != nil {
		return err
	}
	in.render(os.Stdout, plainMarkup, clock(), 0)
	fmt.Println()
	if in.Refusal != "" {
		return errors.New("refused to ban " + t.String())
	}
	if o.db != "" {
		return errors.New("offline mode (--db): banning needs the live fail2ban server")
	}
	free := in.freeJails()
	if len(free) == 0 {
		return fmt.Errorf("there is no jail left to ban %s in", t)
	}

	stdin := bufio.NewReader(os.Stdin)
	ask := func(question string) string {
		fmt.Print(question)
		answer, _ := stdin.ReadString('\n')
		return strings.TrimSpace(answer)
	}
	var chosen f2b.JailInfo
	if *jail != "" {
		found := false
		for _, j := range in.Jails {
			if j.Name == *jail {
				chosen, found = j, true
			}
		}
		if !found {
			return fmt.Errorf("there is no jail %q", *jail)
		}
		if in.bannedJails()[chosen.Name] {
			return fmt.Errorf("%s is banned in %s already", t, chosen.Name)
		}
	} else {
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			return fmt.Errorf("%w: name the jail with --jail", errUsage)
		}
		fmt.Println("Ban it in which jail?")
		for i, j := range free {
			fmt.Printf("  %2d  %-22s %s\n", i+1, j.Name, jailChoice(j, active))
		}
		answer := ask(fmt.Sprintf("Jail number (1-%d), or Enter to cancel: ", len(free)))
		n, err := strconv.Atoi(answer)
		if answer == "" || err != nil || n < 1 || n > len(free) {
			return errors.New("cancelled, nothing was banned")
		}
		chosen = free[n-1]
	}
	if !*yes {
		a := strings.ToLower(ask(fmt.Sprintf("Ban %s in %s %s? [y/N] ", t, chosen.Name, fmtBanTime(chosen.BanTime))))
		if a != "y" && a != "yes" {
			return errors.New("cancelled, nothing was banned")
		}
	}
	failed := 0
	for _, p := range t.Prefixes {
		switch err := be.Ban(chosen.Name, entry(p)); {
		case err == nil:
			fmt.Printf("banned %s in %s\n", entry(p), chosen.Name)
		case errors.Is(err, f2b.ErrAlreadyBanned):
			fmt.Printf("%s was banned in %s already\n", entry(p), chosen.Name)
		default:
			failed++
			fmt.Fprintf(os.Stderr, "gof2b: %s: %v\n", entry(p), err)
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d bans failed", failed, len(t.Prefixes))
	}
	return nil
}

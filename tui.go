// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"github.com/m4gur4/gof2b/internal/f2b"
)

const (
	viewBans   = "bans"
	viewStats  = "stats"
	viewDetail = "detail"

	defaultRefresh = 60 // seconds

	// hourlyPanelWidth fits a line of the hourly chart: date, bar, count.
	hourlyPanelWidth = 14 + barWidth + 12
	// periodsPanelWidth is the least width that shows the bans per period.
	periodsPanelWidth = 54
)

// helpHeight is the height of the help window when the terminal has room.
const helpHeight = 29

const helpKeys = ` [yellow::b]Keys[-:-:-]

 [yellow]1[-]            banned IPs
 [yellow]2[-]            statistics
 [yellow]3[-]            analysis: attempts, what bans achieve, repeat offenders, subnets
 [yellow]4[-]            live: bans and attempts as they happen; [yellow]a[-] hides attempts
 [yellow]5[-]            check-up of the fail2ban setup
 [yellow]f[-]            find an address: its bans, why, its history; then [yellow]u[-] unbans it
 [yellow]Up Down[-]      move; also PgUp, PgDn, Home, End
 [yellow]Tab[-]          switch between the jail list and the bans,
              or between the two statistics panels
 [yellow]Left Right[-]   go to the jail list, back to the bans
 [yellow]Enter[-]        details of the selected IP: its jails and history
 [yellow]u[-]            unban the selected IP (asks first)
 [yellow]b[-]            ban an address, subnet or range: shows its country, asks the jail
 [yellow]/[-]            filter by part of an IP or jail name
 [yellow]Esc[-]          clear the filter, close a window
 [yellow]s[-]            change the sort order
 [yellow]r[-]            reload now; on tabs 3 and 5: compute again
 [yellow]?[-]            this help
 [yellow]q[-]            quit; in the details window: back

 Up Down scroll this window; any other key closes it.`

// sortModes are the orders of the bans table, cycled with "s".
var sortModes = []struct {
	name  string
	less  func(a, b f2b.Ban) bool
	geo   bool // only with a GeoIP database
	count bool // only when the ban numbers are known
}{
	{"newest first", func(a, b f2b.Ban) bool { return a.Time.After(b.Time) }, false, false},
	{"oldest first", func(a, b f2b.Ban) bool { return a.Time.Before(b.Time) }, false, false},
	{"expires soonest", func(a, b f2b.Ban) bool { return expiryKey(a).Before(expiryKey(b)) }, false, false},
	{"IP", lessIP, false, false},
	{"jail", func(a, b f2b.Ban) bool {
		if a.Jail != b.Jail {
			return a.Jail < b.Jail
		}
		return a.Time.After(b.Time)
	}, false, false},
	{"country", func(a, b f2b.Ban) bool {
		// Unknown countries go last.
		if a.Country != b.Country {
			return a.Country != "" && (b.Country == "" || a.Country < b.Country)
		}
		return a.Time.After(b.Time)
	}, true, false},
	{"most banned", func(a, b f2b.Ban) bool {
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		return a.Time.After(b.Time)
	}, false, true},
}

var farFuture = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)

// expiryKey orders bans by their end; permanent and unknown ones go last.
func expiryKey(b f2b.Ban) time.Time {
	if end, ok := b.Expires(); ok {
		return end
	}
	return farFuture
}

func banAddr(s string) (netip.Addr, bool) {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap(), true
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Addr().Unmap(), true
	}
	return netip.Addr{}, false
}

// lessIP orders addresses numerically, so that 9.0.0.1 precedes 10.0.0.1.
func lessIP(a, b f2b.Ban) bool {
	x, okx := banAddr(a.IP)
	y, oky := banAddr(b.IP)
	if okx && oky {
		if c := x.Compare(y); c != 0 {
			return c < 0
		}
		return a.Jail < b.Jail
	}
	return a.IP < b.IP
}

// warnSink collects backend warnings, which cannot go to the terminal while
// the TUI owns it.
type warnSink struct {
	mu   sync.Mutex
	msgs []string
}

func (s *warnSink) add(msg string) {
	s.mu.Lock()
	s.msgs = append(s.msgs, msg)
	s.mu.Unlock()
}

func (s *warnSink) take() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	msgs := s.msgs
	s.msgs = nil
	return msgs
}

// snapshot is one reading of the fail2ban state.
type snapshot struct {
	at       time.Time
	active   []f2b.Ban
	jails    []string
	report   *report
	statsErr error
	err      error
}

func takeSnapshot(be f2b.Backend, now time.Time) snapshot {
	s := snapshot{at: now}
	if s.active, s.err = be.Active(); s.err != nil {
		return s
	}
	if s.jails, s.err = be.Jails(); s.err != nil {
		return s
	}
	s.report, s.statsErr = buildReport(be, now)
	return s
}

type tui struct {
	app      *tview.Application
	be       f2b.Backend
	clock    func() time.Time
	offline  bool
	geo      bool // a GeoIP database gives the countries
	refresh  time.Duration
	warnings *warnSink
	beMu     sync.Mutex    // one backend call at a time
	done     chan struct{} // closed when the screen ends

	// The whole fail2ban log, cached; guarded by beMu.
	events   []f2b.Event
	eventsAt time.Time

	// Everything below belongs to the UI goroutine.
	data    snapshot
	loaded  bool
	loading bool

	view      string // viewBans, viewStats or viewDetail
	overlay   string // name of the window on top, if any
	filtering bool   // the filter input has the keyboard
	typing    bool   // the find input has the keyboard
	prevView  string // the view the details were opened from
	counted   bool   // the bans know which ban of their address they are

	analysisDone bool // the Analysis tab has been computed
	doctorDone   bool // the check-up has been run
	doctorIssues int  // problems and warnings it found

	live         []f2b.Event // the events of the Live tab, oldest first
	liveOn       bool        // the log is being followed
	liveNote     string
	liveAttempts bool          // attempts are shown, not only bans
	liveEvery    time.Duration // how often the log is checked; 0 is the default
	status       string        // one-off message in the bottom line
	jail         string        // "" is all jails
	filter       string
	sortMode     int
	rows         []f2b.Ban // the bans shown, filtered and sorted
	detailIP     string
	jailKeys     []string // jail of each list item; "" is all
	listBusy     bool     // the jail list is being rebuilt

	pages     *tview.Pages
	body      *tview.Pages
	bottom    *tview.Pages
	bansFlex  *tview.Flex
	header    *tview.TextView
	footer    *tview.TextView
	jailList  *tview.List
	table     *tview.Table
	stats     *tview.TextView // bans per period, repeatedly banned IPs
	hourly    *tview.TextView // bans per hour
	statsFlex *tview.Flex
	narrow    bool    // the terminal is too narrow for two statistics panels
	height    int     // of the terminal, as last drawn
	width     int     // of the terminal, as last drawn
	detailRes *lookup // what the details window shows, kept to wrap it again
	detailNow time.Time
	detail    *tview.TextView
	filterBox *tview.InputField
	findBox   *tview.InputField
	banBox    *tview.InputField

	analysisView *tview.TextView
	liveView     *tview.TextView
	doctorView   *tview.TextView
}

func newTUI(be f2b.Backend, clock func() time.Time, offline bool, refresh time.Duration, warnings *warnSink) *tui {
	t := &tui{be: be, clock: clock, offline: offline, geo: geoOf(be) != nil, refresh: refresh, warnings: warnings, view: viewBans, prevView: viewBans,
		done: make(chan struct{}), liveAttempts: true}
	tview.Styles.PrimitiveBackgroundColor = tcell.ColorDefault
	tview.Styles.ContrastBackgroundColor = tcell.ColorDarkBlue

	t.app = tview.NewApplication()
	t.header = tview.NewTextView().SetDynamicColors(true).SetWrap(false)
	t.footer = tview.NewTextView().SetDynamicColors(true).SetWrap(false)
	for _, bar := range []*tview.TextView{t.header, t.footer} {
		bar.SetBackgroundColor(barColor)
		bar.SetTextColor(tcell.ColorWhite)
	}
	t.filterBox = barInput(" filter: ")
	t.filterBox.SetChangedFunc(func(text string) {
		if t.filtering {
			t.filter = text
			t.applyView(false)
		}
	})
	t.filterBox.SetDoneFunc(func(key tcell.Key) {
		if key == tcell.KeyEscape {
			t.filter = ""
			t.applyView(false)
		}
		t.filtering = false
		t.bottom.SwitchToPage("hints")
		t.app.SetFocus(t.table)
	})
	t.findBox = barInput(" find IP: ")
	t.findBox.SetDoneFunc(t.endFind)
	t.banBox = barInput(" ban IP, subnet or range: ")
	t.banBox.SetDoneFunc(t.endBan)
	t.bottom = tview.NewPages().
		AddPage("hints", t.footer, true, true).
		AddPage("filter", t.filterBox, true, false).
		AddPage("find", t.findBox, true, false).
		AddPage("ban", t.banBox, true, false)

	t.jailList = tview.NewList().ShowSecondaryText(false).SetHighlightFullLine(true)
	t.jailList.SetBorder(true).SetTitle(" Jails ")
	t.jailList.SetChangedFunc(func(i int, _, _ string, _ rune) {
		if t.listBusy || i < 0 || i >= len(t.jailKeys) {
			return
		}
		t.jail = t.jailKeys[i]
		t.applyView(false)
	})

	t.table = tview.NewTable().SetSelectable(true, false).SetFixed(1, 0).SetContent(&banRows{t: t})
	t.table.SetBorder(true)
	t.table.SetSelectedFunc(func(row, _ int) {
		if b, ok := t.rowAt(row); ok {
			t.openDetail(b.IP)
		}
	})
	// Enter on a jail goes on to its bans.
	t.jailList.SetSelectedFunc(func(int, string, string, rune) { t.app.SetFocus(t.table) })
	markPane(t.jailList.Box, func(s tcell.Style) { t.jailList.SetSelectedStyle(s) })
	markPane(t.table.Box, func(s tcell.Style) { t.table.SetSelectedStyle(s) })

	t.bansFlex = tview.NewFlex().
		AddItem(t.jailList, 30, 0, false).
		AddItem(t.table, 0, 1, true)

	t.stats = tview.NewTextView().SetDynamicColors(true).SetWrap(false)
	t.stats.SetBorder(true).SetTitle(" Bans per period ")
	t.stats.SetText("\n Loading ...")
	t.hourly = tview.NewTextView().SetDynamicColors(true).SetWrap(false)
	t.hourly.SetBorder(true).SetTitle(" Bans per hour ")
	t.statsFlex = tview.NewFlex().
		AddItem(t.stats, 0, 1, true).
		AddItem(t.hourly, hourlyPanelWidth, 0, false)
	t.detail = tview.NewTextView().SetDynamicColors(true).SetWrap(false)
	t.detail.SetBorder(true)
	textTab := func(title string) *tview.TextView {
		v := tview.NewTextView().SetDynamicColors(true).SetWrap(false)
		v.SetBorder(true).SetTitle(" " + title + " ")
		return v
	}
	t.analysisView, t.liveView, t.doctorView = textTab("Analysis"), textTab("Live"), textTab("Check-up")

	t.body = tview.NewPages().
		AddPage(viewBans, t.bansFlex, true, true).
		AddPage(viewStats, t.statsFlex, true, false).
		AddPage(viewAnalysis, t.analysisView, true, false).
		AddPage(viewLive, t.liveView, true, false).
		AddPage(viewDoctor, t.doctorView, true, false).
		AddPage(viewDetail, t.detail, true, false)
	root := tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(t.header, 1, 0, false).
		AddItem(t.body, 0, 1, true).
		AddItem(t.bottom, 1, 0, false)
	t.pages = tview.NewPages().AddPage("root", root, true, true)
	t.app.SetRoot(t.pages, true).SetFocus(t.table)
	t.app.SetInputCapture(t.onKey)
	t.app.SetBeforeDrawFunc(func(screen tcell.Screen) bool {
		width, height := screen.Size()
		t.height = height
		t.fit(width)
		return false
	})

	t.applyView(false)
	t.drawChrome()
	return t
}

// run shows the screen until the user quits.
func (t *tui) run() error {
	t.startLoad()
	done := t.done
	defer close(done)
	if t.refresh > 0 {
		go func() {
			ticker := time.NewTicker(t.refresh)
			defer ticker.Stop()
			for {
				select {
				case <-done:
					return
				case <-ticker.C:
					t.app.QueueUpdateDraw(func() {
						if t.overlay == "" {
							t.startLoad()
						}
					})
				}
			}
		}()
	}
	return t.app.Run()
}

// startLoad reads the fail2ban state in the background.
func (t *tui) startLoad() {
	if t.loading {
		return
	}
	t.loading = true
	t.drawChrome()
	go func() {
		t.beMu.Lock()
		s := takeSnapshot(t.be, t.clock())
		t.beMu.Unlock()
		t.app.QueueUpdateDraw(func() {
			t.loading = false
			t.setData(s)
		})
	}()
}

func (t *tui) setData(s snapshot) {
	warnings := t.warnings.take()
	switch {
	case s.err != nil:
		t.status = statusError(s.err.Error())
	case len(warnings) > 0:
		t.status = statusError(strings.Join(warnings, "; "))
	}
	if s.err == nil {
		t.data = s
		t.loaded = true
		t.counted = hasCount(s.active)
		if !t.doctorDone {
			t.runDoctor(false) // once, so that the Doctor tab can flag trouble
		}
		t.rebuildJails()
		t.applyView(true)
		t.drawStats()
	}
	t.drawChrome()
}

// rebuildJails refills the jail list, keeping the selected jail.
func (t *tui) rebuildJails() {
	counts := map[string]int{}
	for _, b := range t.data.active {
		counts[b.Jail]++
	}
	names := append([]string(nil), t.data.jails...)
	known := map[string]bool{}
	for _, n := range names {
		known[n] = true
	}
	for n := range counts {
		if !known[n] {
			names = append(names, n)
		}
	}
	width := len("All jails")
	for _, n := range names {
		if len(n) > width {
			width = len(n)
		}
	}

	t.listBusy = true
	t.jailList.Clear()
	t.jailKeys = t.jailKeys[:0]
	selected := 0
	add := func(key, label string, n int) {
		if key == t.jail {
			selected = len(t.jailKeys)
		}
		t.jailKeys = append(t.jailKeys, key)
		t.jailList.AddItem(tview.Escape(fmt.Sprintf(" %-*s %6d ", width, label, n)), "", 0, nil)
	}
	add("", "All jails", len(t.data.active))
	for _, n := range names {
		add(n, n, counts[n])
	}
	if t.jailKeys[selected] != t.jail {
		t.jail = "" // the selected jail is gone
	}
	t.jailList.SetCurrentItem(selected)
	t.listBusy = false
	t.bansFlex.ResizeItem(t.jailList, width+11, 0)
}

// applyView recomputes the rows shown from the data, the jail, the filter and
// the sort order. With keep, the selected ban stays selected if still shown.
func (t *tui) applyView(keep bool) {
	var selected f2b.Ban
	hadSelection := false
	if keep {
		row, _ := t.table.GetSelection()
		selected, hadSelection = t.rowAt(row)
	}

	needle := strings.ToLower(strings.TrimSpace(t.filter))
	t.rows = t.rows[:0]
	inJail := 0
	for _, b := range t.data.active {
		if t.jail != "" && b.Jail != t.jail {
			continue
		}
		inJail++
		if needle != "" && !strings.Contains(strings.ToLower(b.IP), needle) && !strings.Contains(strings.ToLower(b.Jail), needle) && strings.ToLower(b.Country) != needle {
			continue
		}
		t.rows = append(t.rows, b)
	}
	sort.SliceStable(t.rows, func(i, j int) bool { return sortModes[t.sortMode].less(t.rows[i], t.rows[j]) })

	title := fmt.Sprintf(" Banned IPs: %d", len(t.rows))
	if len(t.rows) != inJail {
		title += fmt.Sprintf(" of %d", inJail)
	}
	if t.jail != "" {
		title += " in " + t.jail
	}
	title += " | sort: " + sortModes[t.sortMode].name
	if needle != "" {
		title += " | filter: " + needle
	}
	t.table.SetTitle(tview.Escape(title) + " ")

	row := 1
	if hadSelection {
		for i, b := range t.rows {
			if b.Jail == selected.Jail && b.IP == selected.IP {
				row = i + 1
				break
			}
		}
	}
	if row == 1 {
		t.table.ScrollToBeginning()
	}
	t.table.Select(row, 0)
}

// markPane shows which of the two panes of the Bans tab takes the arrow keys:
// a yellow frame and a reversed selection. The other pane keeps its selection
// underlined, so it still shows which jail or ban is chosen. Reverse video and
// underlining read well whatever colours the terminal uses.
func markPane(box *tview.Box, setSelected func(tcell.Style)) {
	mark := func(active bool) {
		if active {
			box.SetBorderColor(tcell.ColorYellow).SetTitleColor(tcell.ColorYellow)
			setSelected(tcell.StyleDefault.Reverse(true))
		} else {
			box.SetBorderColor(tview.Styles.BorderColor).SetTitleColor(tview.Styles.TitleColor)
			setSelected(tcell.StyleDefault.Underline(true).Bold(true))
		}
	}
	box.SetFocusFunc(func() { mark(true) })
	box.SetBlurFunc(func() { mark(false) })
	mark(false)
}

// emptyText says why the bans table shows nothing.
func (t *tui) emptyText() string {
	switch {
	case !t.loaded:
		return "Loading ..."
	case len(t.data.active) == 0:
		return "Nothing is banned."
	case strings.TrimSpace(t.filter) != "":
		return "No bans match the filter."
	case t.jail != "":
		return "Nothing is banned in " + t.jail + "."
	}
	return ""
}

// rowAt returns the ban shown in the given table row; row 0 is the header.
func (t *tui) rowAt(row int) (f2b.Ban, bool) {
	if row < 1 || row > len(t.rows) {
		return f2b.Ban{}, false
	}
	return t.rows[row-1], true
}

func (t *tui) drawStats() {
	switch rep := t.data.report; {
	case t.data.statsErr != nil:
		t.stats.SetText("\n [red]No statistics: " + tview.Escape(t.data.statsErr.Error()) + "[-]")
		t.hourly.SetText("")
	case rep != nil:
		var left, right bytes.Buffer
		rep.renderPeriods(&left, tuiMarkup)
		fmt.Fprintln(&left)
		if rep.renderCountries(&left, tuiMarkup) {
			fmt.Fprintln(&left)
		}
		rep.renderRepeated(&left, tuiMarkup)
		rep.renderHourly(&right, tuiMarkup)
		t.stats.SetText(indent(left.String()))
		t.hourly.SetText(indent(right.String()))
	}
}

// fit lays the statistics panels side by side on a wide terminal and one
// above the other on a narrow one.
func (t *tui) fit(width int) {
	if width != t.width {
		t.width = width
		if t.view == viewDetail {
			t.drawDetail(false) // wrap the details to the new width
		}
	}
	narrow := width < hourlyPanelWidth+periodsPanelWidth
	if narrow == t.narrow {
		return
	}
	t.narrow = narrow
	if narrow {
		t.statsFlex.SetDirection(tview.FlexRow).ResizeItem(t.hourly, 0, 1)
	} else {
		t.statsFlex.SetDirection(tview.FlexColumn).ResizeItem(t.hourly, hourlyPanelWidth, 0)
	}
}

func indent(text string) string {
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	return "\n " + strings.Join(lines, "\n ")
}

// drawChrome redraws the top and the bottom line.
func (t *tui) drawChrome() {
	tab := func(key, label, view, badge string) string {
		if t.view == view || (t.view == viewDetail && view == t.prevView) {
			return fmt.Sprintf("[black:%s:b] %s %s [-:-:-]%s", goldHex, key, label, badge)
		}
		return fmt.Sprintf(" %s%s[-:-:-] %s%s ", keyTag, key, label, badge)
	}
	info := "loading ..."
	if t.loaded {
		jails := map[string]bool{}
		for _, b := range t.data.active {
			jails[b.Jail] = true
		}
		info = fmt.Sprintf("%d bans in %d jails | updated %s", len(t.data.active), len(jails), t.data.at.Local().Format("15:04:05"))
		if t.loading {
			info += " | loading ..."
		}
	}
	mode := ""
	switch {
	case t.offline:
		mode = "  " + badgeTag("offline copy", "white", redHex)
	case t.refresh > 0:
		mode = fmt.Sprintf(" | refresh %ds", int(t.refresh/time.Second))
	}
	doctorBadge := ""
	if t.doctorIssues > 0 {
		doctorBadge = badgeTag(fmt.Sprintf("%d!", t.doctorIssues), "white", redHex)
	}
	t.header.SetText(titleTag + " " + tab("1", "Bans", viewBans, "") + tab("2", "Stats", viewStats, "") + tab("3", "Analysis", viewAnalysis, "") +
		tab("4", "Live", viewLive, "") + tab("5", "Doctor", viewDoctor, doctorBadge) + "[#bcbcbc]| " + info + "[-]" + mode)

	hints := ""
	switch t.view {
	case viewBans:
		hints = keyHints("Enter", "details", "u", "unban", "b", "ban", "f", "find IP", "/", "filter", "s", "sort", "Tab <- ->", "jails", "r", "reload", "?", "help", "q", "quit")
	case viewStats:
		hints = keyHints("Up Down", "scroll", "Tab", "other panel", "f", "find IP", "r", "reload", "?", "help", "q", "quit")
	case viewAnalysis, viewDoctor:
		hints = keyHints("Up Down", "scroll", "r", "compute again", "f", "find IP", "?", "help", "q", "quit")
	case viewLive:
		hints = keyHints("a", "attempts on/off", "Up Down", "scroll", "f", "find IP", "?", "help", "q", "quit")
	case viewDetail:
		hints = keyHints("u", "unban", "b", "ban", "f", "find another IP", "Up Down", "scroll", "Esc", "back", "?", "help")
	}
	if t.status != "" {
		hints = t.status
	}
	t.footer.SetText(" " + hints)
}

// show switches to one of the main views.
func (t *tui) show(view string) {
	t.view = view
	t.body.SwitchToPage(view)
	t.focusView()
	t.drawChrome()
}

func (t *tui) focusView() {
	switch t.view {
	case viewBans:
		t.app.SetFocus(t.table)
	case viewStats:
		t.app.SetFocus(t.stats)
	case viewAnalysis:
		t.app.SetFocus(t.analysisView)
	case viewLive:
		t.app.SetFocus(t.liveView)
	case viewDoctor:
		t.app.SetFocus(t.doctorView)
	case viewDetail:
		t.app.SetFocus(t.detail)
	}
}

func (t *tui) openOverlay(name string, p tview.Primitive) {
	t.overlay = name
	t.pages.AddPage(name, p, true, true)
	t.app.SetFocus(p)
}

func (t *tui) closeOverlay() {
	t.pages.RemovePage(t.overlay)
	t.overlay = ""
	t.focusView()
}

func (t *tui) showHelp() {
	text := tview.NewTextView().SetDynamicColors(true).SetText(" " + titleTag + " [::b]" + version + "[::-]  by " + author + "\n Free software under the GNU GPL v3 or later; gof2b license shows the terms.\n\n" + helpKeys)
	text.SetBorder(true).SetTitle(" Help ")
	// The window fits the terminal; when it is cut short, the arrows scroll it.
	height := helpHeight
	if t.height > 0 && height > t.height-2 {
		height = max(t.height-2, 5)
	}
	box := tview.NewFlex().
		AddItem(nil, 0, 1, false).
		AddItem(tview.NewFlex().SetDirection(tview.FlexRow).
			AddItem(nil, 0, 1, false).
			AddItem(text, height, 0, true).
			AddItem(nil, 0, 1, false), 86, 0, true).
		AddItem(nil, 0, 1, false)
	t.openOverlay("help", box)
}

// dialog puts up a window with a text and buttons. done receives the index of
// the button pressed, or -1 for Esc. The first button has the keyboard.
func (t *tui) dialog(title, text string, buttons []string, done func(button int)) {
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	width := 0
	for _, l := range lines {
		if n := tview.TaggedStringWidth(l); n > width {
			width = n
		}
	}
	buttonsWidth := 0
	for _, b := range buttons {
		buttonsWidth += len(b) + 4
	}
	if buttonsWidth > width {
		width = buttonsWidth
	}

	body := tview.NewTextView().SetDynamicColors(true).SetWrap(false).SetText(strings.Join(lines, "\n"))
	form := tview.NewForm().SetButtonsAlign(tview.AlignCenter)
	form.SetBorderPadding(0, 0, 0, 0)
	finish := func(button int) {
		t.closeOverlay()
		done(button)
	}
	for i, label := range buttons {
		form.AddButton(label, func() { finish(i) })
		// Arrow keys move between the buttons, as Tab does.
		form.GetButton(i).SetInputCapture(func(ev *tcell.EventKey) *tcell.EventKey {
			switch ev.Key() {
			case tcell.KeyRight, tcell.KeyDown:
				return tcell.NewEventKey(tcell.KeyTab, 0, tcell.ModNone)
			case tcell.KeyLeft, tcell.KeyUp:
				return tcell.NewEventKey(tcell.KeyBacktab, 0, tcell.ModNone)
			}
			return ev
		})
	}
	form.SetCancelFunc(func() { finish(-1) })

	frame := tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(body, len(lines)+1, 0, false).
		AddItem(form, 1, 0, true)
	frame.Box = tview.NewBox() // a Flex is see-through otherwise
	frame.SetBorder(true).SetTitle(" "+title+" ").SetBorderPadding(1, 1, 2, 2)
	box := tview.NewFlex().
		AddItem(nil, 0, 1, false).
		AddItem(tview.NewFlex().SetDirection(tview.FlexRow).
			AddItem(nil, 0, 1, false).
			AddItem(frame, len(lines)+6, 0, true).
			AddItem(nil, 0, 1, false), width+6, 0, true).
		AddItem(nil, 0, 1, false)
	t.openOverlay("dialog", box)
}

// showMessage puts up a window with one OK button.
func (t *tui) showMessage(title, text string) {
	t.dialog(title, text, []string{"OK"}, func(int) {})
}
func (t *tui) onKey(ev *tcell.EventKey) *tcell.EventKey {
	if t.overlay == "help" {
		switch ev.Key() {
		case tcell.KeyUp, tcell.KeyDown, tcell.KeyPgUp, tcell.KeyPgDn, tcell.KeyHome, tcell.KeyEnd:
			return ev // the help window scrolls
		}
		t.closeOverlay()
		return nil
	}
	if t.overlay != "" || t.filtering || t.typing {
		return ev // the window on top, or an input line, handles its keys
	}
	if t.status != "" {
		t.status = ""
		t.drawChrome()
	}
	key, r := ev.Key(), ev.Rune()
	if key != tcell.KeyRune {
		r = 0
	}

	if t.view == viewDetail {
		switch {
		case key == tcell.KeyEscape || key == tcell.KeyBackspace || key == tcell.KeyBackspace2 || r == 'q':
			t.show(t.prevView)
		case r == 'u':
			t.askUnban(t.detailIP, "")
		case r == 'f':
			t.startFind()
		case r == 'b':
			t.startBan(t.detailIP)
		case r == '?':
			t.showHelp()
		default:
			return ev
		}
		return nil
	}

	switch {
	case r == 'q':
		t.app.Stop()
	case r == '1':
		t.show(viewBans)
	case r == '2':
		t.show(viewStats)
	case r == '3':
		t.showAnalysis(false)
	case r == '4':
		t.show(viewLive)
		t.startLive()
	case r == '5':
		t.showDoctor(false)
	case r == 'f':
		t.startFind()
	case r == 'b':
		t.startBan("")
	case r == 'r' && t.view == viewAnalysis:
		t.showAnalysis(true)
	case r == 'r' && t.view == viewDoctor:
		t.showDoctor(true)
	case r == 'r':
		t.startLoad()
	case r == '?':
		t.showHelp()
	case t.view == viewLive:
		if r != 'a' {
			return ev
		}
		t.liveAttempts = !t.liveAttempts
		t.drawLive()
	case t.view == viewAnalysis || t.view == viewDoctor:
		return ev
	case t.view == viewStats:
		if key != tcell.KeyTab && key != tcell.KeyBacktab {
			return ev
		}
		if t.app.GetFocus() == t.stats {
			t.app.SetFocus(t.hourly)
		} else {
			t.app.SetFocus(t.stats)
		}
	case key == tcell.KeyLeft:
		t.app.SetFocus(t.jailList)
	case key == tcell.KeyRight:
		t.app.SetFocus(t.table)
	case key == tcell.KeyTab || key == tcell.KeyBacktab:
		if t.app.GetFocus() == t.table {
			t.app.SetFocus(t.jailList)
		} else {
			t.app.SetFocus(t.table)
		}
	case key == tcell.KeyEscape:
		if t.filter != "" {
			t.filter = ""
			t.applyView(false)
		}
	case r == '/':
		t.filtering = true
		t.filterBox.SetText(t.filter)
		t.bottom.SwitchToPage("filter")
		t.app.SetFocus(t.filterBox)
	case r == 's':
		for {
			t.sortMode = (t.sortMode + 1) % len(sortModes)
			if m := sortModes[t.sortMode]; (!m.geo || t.geo) && (!m.count || t.counted) {
				break
			}
		}
		t.applyView(false)
	case r == 'u':
		row, _ := t.table.GetSelection()
		if b, ok := t.rowAt(row); ok {
			t.askUnban(b.IP, b.Jail)
		}
	default:
		return ev
	}
	return nil
}

// drawDetail writes the details of the address into their window, wrapped to
// its width. top scrolls back to the beginning.
func (t *tui) drawDetail(top bool) {
	if t.detailRes == nil {
		return
	}
	// The window's border takes 2 columns, indent 1, and 1 is left free.
	width := max(t.width-4, 40)
	var buf bytes.Buffer
	t.detailRes.render(&buf, tuiMarkup, t.detailNow, width)
	t.detail.SetText(indent(buf.String()))
	if top {
		t.detail.ScrollToBeginning()
	}
}

// openDetail shows the jails and the ban history of one address.
func (t *tui) openDetail(ip string) {
	target, err := parseTarget(ip)
	if err != nil {
		return
	}
	t.detailIP, t.detailRes = ip, nil
	t.detail.SetTitle(" " + tview.Escape(ip) + " ")
	t.detail.SetText("\n Loading the history ...").ScrollToBeginning()
	if t.view != viewDetail {
		t.prevView = t.view
	}
	t.show(viewDetail)
	active := append([]f2b.Ban(nil), t.data.active...)
	go func() {
		t.beMu.Lock()
		events, _ := t.history() // on an error buildLookup reads the log itself and reports it
		res := buildLookup(t.be, active, events, target, "")
		now := t.clock()
		t.beMu.Unlock()
		t.app.QueueUpdateDraw(func() {
			if t.detailIP == ip {
				t.detailRes, t.detailNow = res, now
				t.drawDetail(true)
			}
		})
	}()
}

// askUnban asks whether to unban the address and from which jails. rowJail is
// the jail of the row the request came from, if any.
func (t *tui) askUnban(ip, rowJail string) {
	var in []f2b.Ban
	for _, b := range t.data.active {
		if b.IP == ip {
			in = append(in, b)
		}
	}
	if len(in) == 0 {
		t.showMessage("Unban", tview.Escape(ip)+" is not banned.")
		return
	}
	if t.offline {
		t.showMessage("Unban", "This is an offline copy of the data.\nUnbanning works only on the fail2ban server.")
		return
	}
	byTimeDesc(in)
	now := t.clock()
	var text bytes.Buffer
	fmt.Fprintf(&text, "Unban %s? It is banned in %d jail(s):\n\n", tview.Escape(ip), len(in))
	rows := make([]string, len(in))
	for i, b := range in {
		rows[i] = fmt.Sprintf("%s\t%s\t%s", b.Jail, fmtTime(b.Time), fmtExpiry(b, now))
	}
	writeTable(&text, tuiMarkup, "JAIL\tBANNED AT\tEXPIRES", rows)

	// Cancel comes first: a stray Enter must not unban anything.
	buttons := []string{"Cancel", "Unban"}
	if len(in) > 1 {
		buttons[1] = fmt.Sprintf("All %d jails", len(in))
		if rowJail != "" {
			buttons = append(buttons, "Only "+rowJail)
		}
	}
	t.dialog("Unban", text.String(), buttons, func(button int) {
		switch button {
		case 1:
			t.unban(in)
		case 2:
			for _, b := range in {
				if b.Jail == rowJail {
					t.unban([]f2b.Ban{b})
				}
			}
		}
	})
}

// unban lifts the given bans in the background and reloads.
func (t *tui) unban(bans []f2b.Ban) {
	t.status = "unbanning ..."
	t.drawChrome()
	go func() {
		var done, failed []string
		t.beMu.Lock()
		for _, b := range bans {
			err := t.be.Unban(b.Jail, b.IP)
			if err == nil || errors.Is(err, f2b.ErrNotBanned) {
				done = append(done, b.Jail)
			} else {
				failed = append(failed, b.Jail+": "+err.Error())
			}
		}
		t.beMu.Unlock()
		t.app.QueueUpdateDraw(func() {
			if len(failed) > 0 {
				t.status = statusError("unban of " + bans[0].IP + " failed: " + strings.Join(failed, "; "))
			} else {
				t.status = statusOK("unbanned " + bans[0].IP + " from " + strings.Join(done, ", "))
			}
			if t.view == viewDetail {
				t.show(viewBans)
			}
			t.drawChrome()
			t.startLoad()
		})
	}()
}

// banRows feeds the bans table straight from tui.rows, so that thousands of
// bans cost nothing until they scroll into view.
type banRows struct {
	tview.TableContentReadOnly
	t *tui
}

// columns are the table's columns: the country one only with a GeoIP
// database, the ban number only when the database tells it.
func (c *banRows) columns() []string {
	cols := []string{"BANNED AT", "JAIL", "IP"}
	if c.t.geo {
		cols = append(cols, "CC")
	}
	if c.t.counted {
		cols = append(cols, "BAN#")
	}
	return append(cols, "EXPIRES")
}

// GetRowCount counts the header and the bans. An empty table still gets one
// row, saying why it is empty: tview's Table loops forever on Up and Down
// when it has no selectable row at all.
func (c *banRows) GetRowCount() int    { return max(len(c.t.rows), 1) + 1 }
func (c *banRows) GetColumnCount() int { return len(c.columns()) }

func (c *banRows) GetCell(row, col int) *tview.TableCell {
	if row == 0 {
		name := c.columns()[col]
		return tview.NewTableCell(" " + name).
			SetSelectable(false).
			SetTextColor(tcell.ColorYellow).
			SetAttributes(tcell.AttrBold).
			SetExpansion(expansion(name))
	}
	b, ok := c.t.rowAt(row)
	if !ok {
		text := ""
		if row == 1 && col == 0 {
			text = c.t.emptyText()
		}
		return tview.NewTableCell(" " + tview.Escape(text)).SetTextColor(tcell.ColorGray).SetExpansion(1)
	}
	text := ""
	color := tcell.ColorDefault
	switch c.columns()[col] {
	case "BANNED AT":
		text = fmtTime(b.Time)
	case "JAIL":
		text = b.Jail
		color = tcell.ColorTeal
	case "IP":
		text = b.IP
	case "CC":
		text = orDash(b.Country)
	case "BAN#":
		text = fmtCount(b.Count)
		if b.Count >= 3 {
			color = tcell.ColorRed
		}
	case "EXPIRES":
		text = fmtExpiry(b, c.t.clock())
		if b.BanTime < 0 {
			color = tcell.ColorRed
		}
	}
	return tview.NewTableCell(" " + tview.Escape(text)).SetTextColor(color).SetExpansion(expansion(c.columns()[col]))
}

// expansion shares the spare width among the wide columns; the two-letter
// country column keeps to its text.
func expansion(column string) int {
	if column == "CC" || column == "BAN#" {
		return 0
	}
	return 1
}

func cmdTUI(args []string) error {
	var o opts
	fs := newFlags("tui", &o)
	refresh := fs.Int("refresh", defaultRefresh, "")
	rest, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return fmt.Errorf("%w: unexpected argument %q", errUsage, rest[0])
	}
	if *refresh < 0 {
		return fmt.Errorf("%w: --refresh must not be negative", errUsage)
	}
	warnings := &warnSink{}
	be, clock, err := o.open(warnings.add)
	if err != nil {
		return err
	}
	defer be.Close()
	return newTUI(be, clock, o.db != "", time.Duration(*refresh)*time.Second, warnings).run()
}

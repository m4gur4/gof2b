// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"github.com/m4gur4/gof2b/internal/f2b"
)

// startBan asks for an address, a subnet or a range to ban. prefill is put in
// the input line, such as the address of the details window.
func (t *tui) startBan(prefill string) {
	t.typing = true
	t.banBox.SetText(prefill)
	t.bottom.SwitchToPage("ban")
	t.app.SetFocus(t.banBox)
}

func (t *tui) endBan(key tcell.Key) {
	text := strings.TrimSpace(t.banBox.GetText())
	t.typing = false
	t.bottom.SwitchToPage("hints")
	t.focusView()
	if key != tcell.KeyEnter || text == "" {
		return
	}
	target, err := parseBanTarget(text)
	if err != nil {
		t.status = statusError(err.Error())
		t.drawChrome()
		return
	}
	if t.offline {
		t.showMessage("Ban", "This is an offline copy of the data.\nBanning works only on the fail2ban server.")
		return
	}
	t.status = "looking up " + tview.Escape(target.String()) + " ..."
	t.drawChrome()
	active := append([]f2b.Ban(nil), t.data.active...)
	go func() {
		t.beMu.Lock()
		events, _ := t.history() // the log is good to have, not needed to ban
		jails, err := t.be.JailInfo()
		t.beMu.Unlock()
		var in *banInfo
		if err == nil {
			in = gatherBanInfo(target, active, events, jails, geoOf(t.be), localBanContext())
		}
		t.app.QueueUpdateDraw(func() {
			t.status = ""
			if err != nil {
				t.status = statusError(err.Error())
			}
			t.drawChrome()
			if in != nil {
				t.showBanDialog(in, active)
			}
		})
	}()
}

// showBanDialog shows what is known about the target and the jails to ban it
// in. Choosing a jail asks once more before banning.
func (t *tui) showBanDialog(in *banInfo, active []f2b.Ban) {
	width := min(max(t.width-12, 50), 100)
	var buf bytes.Buffer
	in.render(&buf, tuiMarkup, t.clock(), width)
	info := strings.TrimRight(buf.String(), "\n")

	free := in.freeJails()
	switch {
	case in.Refusal != "":
		t.dialog("Ban", info, []string{"OK"}, func(int) {})
		return
	case len(free) == 0:
		t.dialog("Ban", info+"\n\nThere is no jail left to ban it in.", []string{"OK"}, func(int) {})
		return
	}

	lines := strings.Split(info, "\n")
	text := tview.NewTextView().SetDynamicColors(true).SetWrap(false).SetText(info)
	label := tview.NewTextView().SetDynamicColors(true).SetText("[::b]Ban it in which jail?[::-]")
	hint := tview.NewTextView().SetDynamicColors(true).SetText(keyHints("Up Down", "choose", "Enter", "ban in this jail", "Esc", "cancel"))
	hint.SetBackgroundColor(tview.Styles.PrimitiveBackgroundColor)

	nameWidth := 0
	for _, j := range free {
		nameWidth = max(nameWidth, len(j.Name))
	}
	list := tview.NewList().ShowSecondaryText(false).SetHighlightFullLine(true).
		SetSelectedStyle(tcell.StyleDefault.Reverse(true))
	for _, j := range free {
		list.AddItem(tview.Escape(fmt.Sprintf(" %-*s   %s", nameWidth, j.Name, jailChoice(j, active))), "", 0, nil)
	}
	list.SetSelectedFunc(func(i int, _, _ string, _ rune) {
		t.closeOverlay()
		t.confirmBan(in, free[i])
	})
	list.SetDoneFunc(func() { t.closeOverlay() })

	listHeight := min(len(free), 12)
	if t.height > 0 {
		listHeight = max(min(listHeight, t.height-len(lines)-12), 3)
	}
	frame := tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(text, len(lines), 0, false).
		AddItem(nil, 1, 0, false).
		AddItem(label, 1, 0, false).
		AddItem(list, listHeight, 0, true).
		AddItem(nil, 1, 0, false).
		AddItem(hint, 1, 0, false)
	frame.Box = tview.NewBox() // a Flex is see-through otherwise
	frame.SetBorder(true).SetTitle(" Ban ").SetBorderPadding(1, 1, 2, 2)
	height := len(lines) + listHeight + 4 + 4
	box := tview.NewFlex().
		AddItem(nil, 0, 1, false).
		AddItem(tview.NewFlex().SetDirection(tview.FlexRow).
			AddItem(nil, 0, 1, false).
			AddItem(frame, height, 0, true).
			AddItem(nil, 0, 1, false), width+6, 0, true).
		AddItem(nil, 0, 1, false)
	t.openOverlay("ban", box)
}

// confirmBan asks once more, naming the jail and its bantime, with Cancel
// first: a stray Enter must not ban anything.
func (t *tui) confirmBan(in *banInfo, jail f2b.JailInfo) {
	target := in.Target
	text := fmt.Sprintf("Ban %s (%s) in %s %s?", target, addressCount(target.Prefixes), jail.Name, fmtBanTime(jail.BanTime))
	if len(in.Countries) > 0 {
		var parts []string
		for i, s := range in.Countries {
			if i == 3 {
				break
			}
			parts = append(parts, countryLabel(s))
		}
		label := "Country: "
		if len(in.Countries) > 1 {
			label = "Countries: "
		}
		text += "\n" + label + strings.Join(parts, ", ")
	}
	text = tview.Escape(text)
	for _, w := range in.Warnings {
		text += "\n[red]" + tview.Escape("WARNING: "+cut(w, 90)) + "[-]"
	}
	t.dialog("Ban", text, []string{"Cancel", "Ban"}, func(button int) {
		if button == 1 {
			t.ban(target, jail.Name)
		}
	})
}

// ban bans the target in the jail in the background and reloads.
func (t *tui) ban(target banTarget, jail string) {
	t.status = "banning ..."
	t.drawChrome()
	go func() {
		var done, already, failed []string
		t.beMu.Lock()
		for _, p := range target.Prefixes {
			switch err := t.be.Ban(jail, entry(p)); {
			case err == nil:
				done = append(done, entry(p))
			case errors.Is(err, f2b.ErrAlreadyBanned):
				already = append(already, entry(p))
			default:
				failed = append(failed, entry(p)+": "+err.Error())
			}
		}
		t.forgetHistory()
		t.beMu.Unlock()
		t.app.QueueUpdateDraw(func() {
			switch {
			case len(failed) > 0:
				t.status = statusError("ban in " + jail + " failed: " + strings.Join(failed, "; "))
			case len(done) == 0:
				t.status = statusOK(target.String() + " was banned in " + jail + " already")
			default:
				t.status = statusOK("banned " + target.String() + " in " + jail)
			}
			t.drawChrome()
			t.startLoad()
		})
	}()
}

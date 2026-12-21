// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"strings"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

// The colours of the screen's frame: the top line with the tabs and the bottom
// line with the keys sit on a coloured bar, so that they stand apart from the
// content whatever colours the terminal uses.
const (
	barHex   = "#005f87" // the bars: a deep blue
	goldHex  = "#ffd700" // keys and the active tab
	greenHex = "#5fd700" // the name, good news
	redHex   = "#d70000" // trouble
)

var barColor = tcell.GetColor(barHex)

var (
	// titleTag is the name at the left of the top bar.
	titleTag = fmt.Sprintf("[black:%s:b] gof2b [-:-:-]", greenHex)
	// keyTag starts a key name in the bars.
	keyTag = fmt.Sprintf("[%s::b]", goldHex)
)

// badgeTag writes a short text as a badge: its own colours, padded.
func badgeTag(text, fg, bg string) string {
	return fmt.Sprintf("[%s:%s:b] %s [-:-:-]", fg, bg, tview.Escape(text))
}

// keyHints writes the bottom bar from pairs of a key and what it does.
func keyHints(pairs ...string) string {
	var parts []string
	for i := 0; i+1 < len(pairs); i += 2 {
		parts = append(parts, keyTag+tview.Escape(pairs[i])+"[-:-:-] "+tview.Escape(pairs[i+1]))
	}
	return strings.Join(parts, "  ")
}

// statusError and statusOK are messages for the bottom bar.
func statusError(msg string) string { return badgeTag(msg, "white", redHex) }
func statusOK(msg string) string    { return badgeTag(msg, "black", greenHex) }

// barInput is an input line that sits in the bottom bar.
func barInput(label string) *tview.InputField {
	in := tview.NewInputField().SetLabel(label).SetFieldBackgroundColor(tcell.ColorDefault)
	in.SetLabelColor(tcell.GetColor(goldHex))
	in.SetBackgroundColor(barColor)
	return in
}

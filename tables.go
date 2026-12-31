// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"io"
	"strings"
)

// table is one titled table of an analysis. The terminal, the TUI and the
// HTML report all draw it from this description.
type table struct {
	Title string     `json:"title"`
	Note  string     `json:"note,omitempty"`  // a sentence saying how to read it
	Cols  []column   `json:"columns"`         // the header
	Rows  [][]string `json:"rows"`            // cells, as shown
	Empty string     `json:"empty,omitempty"` // shown instead of the table when it has no rows
	Foot  int        `json:"-"`               // the last Foot rows are totals
}

type column struct {
	Name string `json:"name"`
	Num  bool   `json:"numeric,omitempty"` // numbers: aligned to the right
}

func col(name string) column { return column{Name: name} }
func num(name string) column { return column{Name: name, Num: true} }

// FootRows and BodyRows split the rows for the HTML template.
func (t table) BodyRows() [][]string { return t.Rows[:len(t.Rows)-t.Foot] }
func (t table) FootRows() [][]string { return t.Rows[len(t.Rows)-t.Foot:] }

// render writes the table as text: the title in capitals, the note, the
// aligned columns.
func (t table) render(w io.Writer, m markup) {
	fmt.Fprintf(w, "%s%s%s\n", m.head, m.esc(strings.ToUpper(t.Title)), m.off)
	if t.Note != "" {
		for _, line := range wrap(t.Note, textWidth) {
			fmt.Fprintln(w, m.esc(line))
		}
	}
	fmt.Fprintln(w)
	if len(t.Rows) == 0 {
		fmt.Fprintln(w, m.esc(t.Empty))
		return
	}
	width := make([]int, len(t.Cols))
	for i, c := range t.Cols {
		width[i] = len([]rune(c.Name))
	}
	for _, row := range t.Rows {
		for i, cell := range row {
			if i < len(width) && len([]rune(cell)) > width[i] {
				width[i] = len([]rune(cell))
			}
		}
	}
	line := func(cells []string) string {
		var sb strings.Builder
		for i, cell := range cells {
			if i >= len(t.Cols) {
				break
			}
			if i > 0 {
				sb.WriteString("  ")
			}
			gap := strings.Repeat(" ", width[i]-len([]rune(cell)))
			if t.Cols[i].Num {
				sb.WriteString(gap + cell)
			} else {
				sb.WriteString(cell + gap)
			}
		}
		return strings.TrimRight(sb.String(), " ")
	}
	names := make([]string, len(t.Cols))
	for i, c := range t.Cols {
		names[i] = c.Name
	}
	fmt.Fprintf(w, "%s%s%s\n", m.head, m.esc(line(names)), m.off)
	for _, row := range t.Rows {
		fmt.Fprintln(w, m.esc(line(row)))
	}
}

// renderTables writes tables one after another.
func renderTables(w io.Writer, m markup, tables []table) {
	for i, t := range tables {
		if i > 0 {
			fmt.Fprintln(w)
		}
		t.render(w, m)
	}
}

// textWidth is where long explanations are wrapped: wide enough to read
// comfortably, narrow enough for most terminals.
const textWidth = 110

// wrap breaks a text at spaces into lines of at most width characters. A word
// longer than that gets a line of its own.
func wrap(s string, width int) []string {
	var lines []string
	line := ""
	for _, word := range strings.Fields(s) {
		switch {
		case line == "":
			line = word
		case len([]rune(line))+1+len([]rune(word)) <= width:
			line += " " + word
		default:
			lines = append(lines, line)
			line = word
		}
	}
	if line != "" || len(lines) == 0 {
		lines = append(lines, line)
	}
	return lines
}

// wrapIndent breaks a text into lines no wider than width, the first one
// indented by first spaces and the others by rest spaces, so that a long line
// stays one block. A word longer than a whole line, such as a URL, is cut.
func wrapIndent(text string, width, first, rest int) []string {
	var lines []string
	indent := first
	var line []rune // the content of the line being built, without its indent
	flush := func() {
		lines = append(lines, strings.Repeat(" ", indent)+string(line))
		line = line[:0]
		indent = rest
	}
	for _, word := range strings.Fields(text) {
		w := []rune(word)
		for len(w) > 0 {
			avail := max(width-indent, 10)
			switch {
			case len(line) == 0 && len(w) <= avail:
				line = append(line, w...)
				w = nil
			case len(line) > 0 && len(line)+1+len(w) <= avail:
				line = append(append(line, ' '), w...)
				w = nil
			case len(line) > 0:
				flush()
			default: // a word longer than a whole line
				line = append(line, w[:avail]...)
				w = w[avail:]
				flush()
			}
		}
	}
	if len(line) > 0 || len(lines) == 0 {
		flush()
	}
	return lines
}

// cut shortens a long text for a table cell.
func cut(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

// percent writes n as a share of total, with the count: "37 (12%)".
func countShare(n, total int) string {
	return fmt.Sprintf("%d (%s)", n, share(n, total))
}

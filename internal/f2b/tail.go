// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package f2b

import (
	"bytes"
	"io"
	"os"
	"time"
)

// Tail follows a growing fail2ban log and reports the events appended to it.
// It survives log rotation: when the file is replaced or truncated it starts
// again from the beginning of the new one.
type Tail struct {
	path    string
	loc     *time.Location
	file    *os.File
	info    os.FileInfo
	offset  int64
	partial []byte // an unfinished last line
	backlog int64  // bytes before the end to start from, on the first open
	started bool
	cut     bool // reading starts mid-line: drop up to the first line end
}

// NewTail follows the log at path. The first Read returns the events of the
// last backlog bytes of the file, so that the screen does not start empty.
func NewTail(path string, backlog int64) *Tail {
	return &Tail{path: path, loc: time.Local, backlog: backlog}
}

// Path is the file being followed.
func (t *Tail) Path() string { return t.path }

// Close releases the file.
func (t *Tail) Close() {
	if t.file != nil {
		t.file.Close()
		t.file = nil
	}
}

// Read returns the events appended since the previous Read, oldest first.
func (t *Tail) Read() ([]Event, error) {
	st, err := os.Stat(t.path)
	if err != nil {
		return nil, err
	}
	if t.file == nil || !os.SameFile(t.info, st) || st.Size() < t.offset {
		t.Close()
		f, err := os.Open(t.path)
		if err != nil {
			return nil, err
		}
		t.file, t.info, t.offset, t.partial = f, st, 0, nil
		if !t.started {
			if st.Size() > t.backlog {
				t.offset = st.Size() - t.backlog
				t.cut = true // the backlog most likely starts mid-line
			}
			t.started = true
		}
		if _, err := f.Seek(t.offset, io.SeekStart); err != nil {
			return nil, err
		}
	}
	return t.readNew()
}

func (t *Tail) readNew() ([]Event, error) {
	data, err := io.ReadAll(t.file)
	t.offset += int64(len(data))
	if err != nil {
		return nil, err
	}
	data = append(t.partial, data...)
	t.partial = nil
	if t.cut {
		i := bytes.IndexByte(data, '\n')
		if i < 0 {
			return nil, nil // still inside the cut line
		}
		data, t.cut = data[i+1:], false
	}
	if i := bytes.LastIndexByte(data, '\n'); i < 0 {
		t.partial = data
		return nil, nil
	} else if i < len(data)-1 {
		t.partial = append([]byte(nil), data[i+1:]...)
		data = data[:i+1]
	}
	var events []Event
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		line = bytes.TrimRight(line, "\r")
		if ev, ok := parseEvent(string(line), t.loc, nil); ok {
			events = append(events, ev)
		}
	}
	return events, nil
}

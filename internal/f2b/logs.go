// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package f2b

import (
	"bufio"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const logBaseName = "fail2ban.log"

type logFile struct {
	path  string
	mtime time.Time
}

// findLogs expands the given files, directories and glob patterns into the
// log files to read, newest first. A file brings its rotated siblings with it
// (fail2ban.log.1, fail2ban.log.2.gz, ...), also from the immediate
// subdirectories, where logrotate's "olddir" usually points.
func findLogs(specs []string) []logFile {
	var patterns []string
	for _, spec := range specs {
		st, err := os.Stat(spec)
		switch {
		case err == nil && st.IsDir():
			patterns = append(patterns,
				filepath.Join(spec, logBaseName+"*"),
				filepath.Join(spec, "*", logBaseName+"*"))
		case err == nil:
			dir, base := filepath.Split(spec)
			if dir == "" {
				dir = "."
			}
			patterns = append(patterns,
				filepath.Join(dir, base+"*"),
				filepath.Join(dir, "*", base+"*"))
		default:
			patterns = append(patterns, spec)
		}
	}

	seen := map[string]bool{}
	var files []logFile
	for _, p := range patterns {
		matches, _ := filepath.Glob(p)
		for _, m := range matches {
			st, err := os.Stat(m)
			if err != nil || st.IsDir() || seen[m] {
				continue
			}
			seen[m] = true
			files = append(files, logFile{path: m, mtime: st.ModTime()})
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].mtime.After(files[j].mtime) })
	return files
}

// openLog opens a log file, transparently decompressing .gz.
func openLog(path string) (io.ReadCloser, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".gz":
		zr, err := gzip.NewReader(f)
		if err != nil {
			f.Close()
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		return struct {
			io.Reader
			io.Closer
		}{zr, f}, nil
	case ".bz2", ".xz", ".zst":
		f.Close()
		return nil, fmt.Errorf("%s: unsupported compression", path)
	}
	return f, nil
}

func newLineScanner(r io.Reader) *bufio.Scanner {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	return sc
}

// firstLogTime returns the timestamp of the first dated line of a log file.
func firstLogTime(path string, loc *time.Location) (time.Time, bool) {
	r, err := openLog(path)
	if err != nil {
		return time.Time{}, false
	}
	defer r.Close()
	sc := newLineScanner(r)
	for i := 0; i < 50 && sc.Scan(); i++ {
		if t, ok := parseLogTime(sc.Text(), loc); ok {
			return t, true
		}
	}
	return time.Time{}, false
}

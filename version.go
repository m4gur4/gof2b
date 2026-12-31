// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import "fmt"

// version is the gof2b version. A build can set another one:
//
//	go build -ldflags "-X main.version=0.10.1" .
var version = "0.10.0"

// author is who wrote gof2b.
const author = "Sandy"

// versionLine is what `gof2b version` prints, and what the help window and the
// HTML report show: "gof2b 0.10.0 by Sandy".
func versionLine() string {
	return fmt.Sprintf("gof2b %s by %s", version, author)
}

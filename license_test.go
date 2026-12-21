// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// gplSHA256 is the hash of the GPL version 3 as published at
// https://www.gnu.org/licenses/gpl-3.0.txt.
const gplSHA256 = "3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986"

func TestLicenseText(t *testing.T) {
	sum := sha256.Sum256([]byte(licenseText))
	if got := hex.EncodeToString(sum[:]); got != gplSHA256 {
		t.Errorf("LICENSE is not the GPL version 3 text: sha256 %s", got)
	}
	if !strings.Contains(versionLine(), version) || !strings.Contains(licenseNotice, "GNU GPL version 3 or later") {
		t.Errorf("version notice: %q / %q", versionLine(), licenseNotice)
	}
}

// THIRD_PARTY_LICENSES.txt must cover every module compiled into the Linux
// build. After adding or updating a dependency, run: go generate
func TestThirdPartyLicensesUpToDate(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go command")
	}
	cmd := exec.Command("go", "list", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}{{end}}{{end}}", ".")
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
	out, err := cmd.Output()
	if err != nil {
		t.Skipf("go list: %v", err)
	}
	modules := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line != "" {
			modules[line] = true
		}
	}
	if len(modules) == 0 {
		t.Fatal("go list found no modules")
	}
	for m := range modules {
		if !strings.Contains(thirdPartyText, "\n"+m+"\n") {
			t.Errorf("THIRD_PARTY_LICENSES.txt lacks %s: run go generate", m)
		}
	}
	if !strings.Contains(thirdPartyText, "Go (standard library and runtime)") {
		t.Error("THIRD_PARTY_LICENSES.txt lacks the licence of Go itself")
	}
}

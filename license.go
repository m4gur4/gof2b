// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	_ "embed"
	"fmt"
	"os"
)

//go:generate go run licenses_gen.go

// The licence travels inside the program file: gof2b is often copied to a
// server alone, and the GPL wants its text to go with every copy.
var (
	//go:embed LICENSE
	licenseText string
	//go:embed THIRD_PARTY_LICENSES.txt
	thirdPartyText string
)

// licenseNotice is the short statement of the terms, as GNU programs print it
// with their version.
const licenseNotice = `Copyright (C) 2026 ` + author + `
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.
"gof2b license" shows the licence; "gof2b license --libraries" the licences
of the libraries built into gof2b.`

func cmdLicense(args []string) error {
	switch {
	case len(args) == 0:
		fmt.Print(licenseText)
	case len(args) == 1 && (args[0] == "--libraries" || args[0] == "-libraries"):
		fmt.Print(thirdPartyText)
	default:
		return fmt.Errorf("%w: license takes no arguments but --libraries", errUsage)
	}
	return nil
}

func cmdVersion() {
	fmt.Fprintln(os.Stdout, versionLine())
	fmt.Fprintln(os.Stdout, licenseNotice)
}

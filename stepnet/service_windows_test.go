//go:build windows

package stepnet

import "testing"

func TestImagePath(t *testing.T) {
	for in, want := range map[string]string{
		`C:\Program Files\StepSecurity\stepnet.sys`:   `\??\C:\Program Files\StepSecurity\stepnet.sys`,
		`"C:\Program Files\StepSecurity\stepnet.sys"`: `\??\C:\Program Files\StepSecurity\stepnet.sys`,
		`C:\agent\stepnet.sys`:                        `\??\C:\agent\stepnet.sys`,
		`\??\C:\agent\stepnet.sys`:                    `\??\C:\agent\stepnet.sys`,
		`\SystemRoot\System32\drivers\stepnet.sys`:    `\SystemRoot\System32\drivers\stepnet.sys`,
	} {
		if got := imagePath(in); got != want {
			t.Errorf("imagePath(%q) = %q, want %q", in, got, want)
		}
	}
}

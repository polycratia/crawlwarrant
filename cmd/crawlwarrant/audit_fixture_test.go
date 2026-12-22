package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// fixtureReport is the whole text report for testdata/access.log, with the
// padding between columns collapsed to one space.
const fixtureReport = `verified compliant 2
verified violating 1
verified user-initiated 1
claimant 2
no verdict 1
named no published token 1
these counts are kept apart: nothing here adds them up

token operator compliant violating user-initiated claimant no verdict
ChatGPT-User OpenAI 0 0 1 0 0
GPTBot OpenAI 2 1 0 2 1
`

func collapseColumns(text string) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		lines[i] = strings.Join(strings.Fields(line), " ")
	}
	return strings.Join(lines, "\n")
}

func TestAuditPrintsTheWholeReportForTheFixtureLog(t *testing.T) {
	dir := t.TempDir()
	snaps := writeFile(t, dir, "snapshots.json", openAISnapshots)
	version := writeFile(t, dir, "robots.2026-11-01.txt", privateDisallowed)

	code, out, err := exec(t, command{}, "audit", "-now", "2026-11-06T00:00:00Z",
		"-snapshots", snaps, "-robots", version, filepath.Join("testdata", "access.log"))
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if code != exitOK {
		t.Errorf("exit code = %d, want %d: a violation is a finding, not a failure", code, exitOK)
	}
	if got := collapseColumns(out); got != fixtureReport {
		t.Errorf("output =\n%s\nwant\n%s", got, fixtureReport)
	}
}

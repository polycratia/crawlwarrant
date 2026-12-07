package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/polycratia/crawlwarrant/identity"
)

// Every fixture below is a synthetic line from the documentation ranges,
// 192.0.2.0/24 and 2001:db8::/32, read against snapshots written here and
// published nowhere.
const privateDisallowed = "User-agent: *\nDisallow: /private\n"

const openAISnapshots = `{"snapshots":[
  {"operator":"OpenAI","tokens":["GPTBot"],"url":"https://openai.com/gptbot.json",
   "creationTime":"2026-10-31T23:00:00Z","fetchedAt":"2026-11-01T00:00:00Z",
   "maxAge":"336h","prefixes":["192.0.2.0/25"]},
  {"operator":"OpenAI","tokens":["ChatGPT-User"],"url":"https://openai.com/chatgpt-user.json",
   "creationTime":"2026-10-31T23:00:00Z","fetchedAt":"2026-11-01T00:00:00Z",
   "maxAge":"336h","prefixes":["2001:db8::/32"]}
]}`

const googlebotSnapshot = `{"snapshots":[{"operator":"Google","tokens":["Googlebot"],
  "url":"https://developers.google.com/static/crawling/ipranges/common-crawlers.json",
  "creationTime":"2026-10-31T23:00:00Z","fetchedAt":"2026-11-01T00:00:00Z",
  "maxAge":"336h","prefixes":["192.0.2.0/25"]}]}`

// auditJSON is the report audit -json prints, read back as a caller outside Go
// gets it.
type auditJSON struct {
	Counts struct {
		VerifiedCompliant     int
		VerifiedViolating     int
		VerifiedUserInitiated int
		Claimant              int
		Unsettled             int
	}
	Tokens []struct {
		Token    string
		Operator string
		Counts   struct {
			VerifiedCompliant int
			VerifiedViolating int
			Claimant          int
		}
	}
	Results []struct {
		Bucket   string
		Token    string
		Evidence string
		Robots   string
		Reasons  []struct {
			Kind    string
			Message string
		}
	}
	Unnamed int
}

// auditResolver answers the names a test publishes and nothing else, so no
// test here touches live DNS.
type auditResolver struct {
	names map[string][]string
	hosts map[string][]string
}

func (r auditResolver) LookupAddr(_ context.Context, addr string) ([]string, error) {
	return r.names[addr], nil
}

func (r auditResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	addrs, ok := r.hosts[host]
	if !ok {
		return nil, errors.New("no such host")
	}
	return addrs, nil
}

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("writing %s: %v", name, err)
	}
	return path
}

func logLine(ip, when, path, agent string) string {
	return ip + ` - - [` + when + `] "GET ` + path + ` HTTP/1.1" 200 10 "-" "` + agent + `"`
}

func decodeAudit(t *testing.T, out string) auditJSON {
	t.Helper()
	var got auditJSON
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("decoding %q: %v", out, err)
	}
	return got
}

// mixedLog names GPTBot from inside its ranges twice, from outside them once,
// ChatGPT-User from inside its own, and one token nothing publishes.
func mixedLog() string {
	return strings.Join([]string{
		logLine("192.0.2.10", "01/Nov/2026:06:30:00 +0000", "/public", "GPTBot/1.2"),
		logLine("192.0.2.10", "01/Nov/2026:06:31:00 +0000", "/private", "GPTBot/1.2"),
		logLine("192.0.2.200", "01/Nov/2026:06:32:00 +0000", "/private", "GPTBot/1.2"),
		`{"clientIP":"2001:db8::1","userAgent":"ChatGPT-User/1.0","clientRequestPath":"/private","edgeResponseStatus":200,"datetime":"2026-11-01T06:33:00Z"}`,
		logLine("192.0.2.10", "01/Nov/2026:06:34:00 +0000", "/public", "curl/8.4.0"),
		"",
	}, "\n")
}

func TestAuditKeepsTheFourCountsApart(t *testing.T) {
	dir := t.TempDir()
	log := writeFile(t, dir, "access.log", mixedLog())
	snaps := writeFile(t, dir, "snapshots.json", openAISnapshots)
	version := writeFile(t, dir, "robots.2026-11-01.txt", privateDisallowed)

	code, out, err := exec(t, command{}, "audit", "-json", "-now", "2026-11-06T00:00:00Z",
		"-snapshots", snaps, "-robots", version, log)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if code != exitOK {
		t.Errorf("exit code = %d, want %d", code, exitOK)
	}
	got := decodeAudit(t, out)
	if got.Counts.VerifiedCompliant != 1 || got.Counts.VerifiedViolating != 1 ||
		got.Counts.VerifiedUserInitiated != 1 || got.Counts.Claimant != 1 || got.Counts.Unsettled != 0 {
		t.Errorf("counts = %+v, want one line in each of the four buckets", got.Counts)
	}
	if got.Unnamed != 1 {
		t.Errorf("unnamed = %d, want the line naming no published token", got.Unnamed)
	}
	wantBuckets := []string{"verified-compliant", "verified-violating", "claimant", "verified-user-initiated"}
	if len(got.Results) != len(wantBuckets) {
		t.Fatalf("results = %d, want one per line that named a token", len(got.Results))
	}
	for i, want := range wantBuckets {
		if got.Results[i].Bucket != want {
			t.Errorf("result %d landed in %q, want %q", i, got.Results[i].Bucket, want)
		}
	}
	if len(got.Tokens) != 2 || got.Tokens[0].Token != "ChatGPT-User" || got.Tokens[1].Token != "GPTBot" {
		t.Fatalf("tokens = %+v, want a row per token", got.Tokens)
	}
	if gptbot := got.Tokens[1].Counts; gptbot.VerifiedCompliant != 1 || gptbot.VerifiedViolating != 1 || gptbot.Claimant != 1 {
		t.Errorf("GPTBot counts = %+v, want its own three lines kept apart", gptbot)
	}
}

func TestAuditTextPrintsTheCountsAndTheRowsAndNoTotal(t *testing.T) {
	dir := t.TempDir()
	log := writeFile(t, dir, "access.log", mixedLog())
	snaps := writeFile(t, dir, "snapshots.json", openAISnapshots)
	version := writeFile(t, dir, "robots.2026-11-01.txt", privateDisallowed)

	code, out, err := exec(t, command{}, "audit", "-now", "2026-11-06T00:00:00Z",
		"-snapshots", snaps, "-robots", version, log)
	if err != nil || code != exitOK {
		t.Fatalf("run = (%d, %v), want the report", code, err)
	}
	for _, want := range []string{
		"verified compliant",
		"verified violating",
		"verified user-initiated",
		"claimant",
		"kept apart",
		"GPTBot",
		"ChatGPT-User",
		"OpenAI",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output = %q, want it to carry %q", out, want)
		}
	}
	if strings.Contains(strings.ToLower(out), "total") {
		t.Errorf("output = %q, want no total of buckets that answer different questions", out)
	}
}

func TestAuditJudgesEachLineAgainstTheVersionInForce(t *testing.T) {
	dir := t.TempDir()
	log := writeFile(t, dir, "access.log", strings.Join([]string{
		logLine("192.0.2.10", "02/Nov/2026:06:30:00 +0000", "/private", "GPTBot/1.2"),
		logLine("192.0.2.10", "06/Nov/2026:06:30:00 +0000", "/private", "GPTBot/1.2"),
		"",
	}, "\n"))
	snaps := writeFile(t, dir, "snapshots.json", openAISnapshots)
	first := writeFile(t, dir, "robots.2026-11-01.txt", "User-agent: *\nAllow: /\n")
	later := writeFile(t, dir, "later.txt", privateDisallowed)

	code, out, err := exec(t, command{}, "audit", "-json", "-now", "2026-11-07T00:00:00Z",
		"-snapshots", snaps, "-robots", first, "-robots", "2026-11-05="+later, log)
	if err != nil || code != exitOK {
		t.Fatalf("run = (%d, %v), want the report", code, err)
	}
	got := decodeAudit(t, out)
	if got.Counts.VerifiedCompliant != 1 || got.Counts.VerifiedViolating != 1 {
		t.Fatalf("counts = %+v, want the earlier fetch compliant and the later one violating", got.Counts)
	}
	if len(got.Results) != 2 || got.Results[0].Robots != first || got.Results[1].Robots != later {
		t.Errorf("results = %+v, want each line read against the version of its own time", got.Results)
	}
}

func TestAuditLabelsAReverseLookupMadeAtAuditTime(t *testing.T) {
	const name = "crawl-192-0-2-200.googlebot.com"
	dir := t.TempDir()
	log := writeFile(t, dir, "access.log", logLine("192.0.2.200", "01/Nov/2026:06:30:00 +0000", "/public", "Googlebot/2.1")+"\n")
	snaps := writeFile(t, dir, "snapshots.json", googlebotSnapshot)
	version := writeFile(t, dir, "robots.2026-11-01.txt", privateDisallowed)
	c := command{names: auditResolver{
		names: map[string][]string{"192.0.2.200": {name + "."}},
		hosts: map[string][]string{name: {"192.0.2.200"}},
	}}

	code, out, err := exec(t, c, "audit", "-json", "-dns", "-now", "2026-11-06T00:00:00Z",
		"-snapshots", snaps, "-robots", version, log)
	if err != nil || code != exitOK {
		t.Fatalf("run = (%d, %v), want the report", code, err)
	}
	got := decodeAudit(t, out)
	if len(got.Results) != 1 {
		t.Fatalf("results = %+v, want the one line", got.Results)
	}
	res := got.Results[0]
	if res.Bucket != "verified-compliant" || res.Evidence != "fcrdns" {
		t.Fatalf("result = %+v, want the address verified by reverse dns outside the snapshot", res)
	}
	labelled := ""
	for _, r := range res.Reasons {
		if r.Kind == "fcrdns-at-audit-time" {
			labelled = r.Message
		}
	}
	if !strings.Contains(labelled, "2026-11-06T00:00:00Z") || !strings.Contains(labelled, "2026-11-01T06:30:00Z") {
		t.Errorf("reasons = %+v, want the lookup labelled with the audit time and the time of the request", res.Reasons)
	}
}

func TestAuditReadsStandardInput(t *testing.T) {
	dir := t.TempDir()
	snaps := writeFile(t, dir, "snapshots.json", openAISnapshots)
	version := writeFile(t, dir, "robots.2026-11-01.txt", privateDisallowed)
	c := command{in: strings.NewReader(logLine("192.0.2.10", "01/Nov/2026:06:30:00 +0000", "/private", "GPTBot/1.2") + "\n")}

	code, out, err := exec(t, c, "audit", "-json", "-now", "2026-11-06T00:00:00Z",
		"-snapshots", snaps, "-robots", version, "-")
	if err != nil || code != exitOK {
		t.Fatalf("run = (%d, %v), want the report", code, err)
	}
	if got := decodeAudit(t, out); got.Counts.VerifiedViolating != 1 {
		t.Errorf("counts = %+v, want the line read from standard input", got.Counts)
	}
}

func TestAuditReportsALineItCouldNotRead(t *testing.T) {
	dir := t.TempDir()
	log := writeFile(t, dir, "access.log", "not a log line\n")

	code, out, err := exec(t, command{}, "audit", log)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if code != exitErrors {
		t.Errorf("exit code = %d, want %d: the audit ran on what was there", code, exitErrors)
	}
	if !strings.Contains(out, "could not be read") || !strings.Contains(out, "line 1") {
		t.Errorf("output = %q, want the line it could not read named", out)
	}
}

func TestAuditRefusesACloudProviderRangeList(t *testing.T) {
	dir := t.TempDir()
	log := writeFile(t, dir, "access.log", logLine("192.0.2.10", "01/Nov/2026:06:30:00 +0000", "/private", "GPTBot/1.2")+"\n")
	snaps := writeFile(t, dir, "snapshots.json", `[{"operator":"AWS","tokens":["GPTBot"],"url":"https://ip-ranges.amazonaws.com/ip-ranges.json","fetchedAt":"2026-11-01T00:00:00Z","prefixes":["192.0.2.0/24"]}]`)

	code, _, err := exec(t, command{}, "audit", "-snapshots", snaps, log)
	if !errors.Is(err, identity.ErrCloudRangeList) {
		t.Fatalf("error = %v, want it to be %v", err, identity.ErrCloudRangeList)
	}
	if code != exitFailure {
		t.Errorf("exit code = %d, want %d", code, exitFailure)
	}
}

func TestAuditUsage(t *testing.T) {
	for _, args := range [][]string{{"audit"}, {"audit", "-unknown"}, {"audit", "-now", "yesterday", "access.log"}} {
		code, _, err := exec(t, command{}, args...)
		if err == nil {
			t.Errorf("run(%v) = no error, want it refused", args)
		}
		if code != exitFailure {
			t.Errorf("run(%v) exit code = %d, want %d", args, code, exitFailure)
		}
	}
	code, out, err := exec(t, command{}, "audit", "-h")
	if err != nil || code != exitOK || !strings.HasPrefix(out, "usage:") {
		t.Errorf("run(audit -h) = (%d, %q, %v), want the usage text", code, out, err)
	}
}

func TestAuditRefusesARobotsFileWithNoDate(t *testing.T) {
	dir := t.TempDir()
	log := writeFile(t, dir, "access.log", logLine("192.0.2.10", "01/Nov/2026:06:30:00 +0000", "/private", "GPTBot/1.2")+"\n")
	version := writeFile(t, dir, "robots.txt", privateDisallowed)

	code, _, err := exec(t, command{}, "audit", "-robots", version, log)
	if err == nil {
		t.Fatal("no error, want a version to carry the day it took effect")
	}
	if code != exitFailure {
		t.Errorf("exit code = %d, want %d", code, exitFailure)
	}
}

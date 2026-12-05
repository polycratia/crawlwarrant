package audit

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/polycratia/crawlwarrant/identity"
	"github.com/polycratia/crawlwarrant/robots"
)

// Every fixture is a synthetic line from the documentation ranges, read
// against snapshots written here and nowhere published.
var (
	november1 = time.Date(2026, time.November, 1, 0, 0, 0, 0, time.UTC)
	november5 = time.Date(2026, time.November, 5, 0, 0, 0, 0, time.UTC)
	audited   = time.Date(2026, time.November, 6, 0, 0, 0, 0, time.UTC)
)

const privateDisallowed = "User-agent: *\nDisallow: /private\n"

func testSnapshot(t *testing.T, operator string, tokens []string, url string, fetchedAt time.Time, cidrs ...string) identity.Snapshot {
	t.Helper()
	var ps []netip.Prefix
	for _, c := range cidrs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			t.Fatalf("ParsePrefix(%q): %v", c, err)
		}
		ps = append(ps, p)
	}
	s, err := identity.Load(identity.Snapshot{
		Operator:     operator,
		Tokens:       tokens,
		URL:          url,
		CreationTime: fetchedAt.Add(-time.Hour),
		FetchedAt:    fetchedAt,
		MaxAge:       72 * time.Hour,
		Prefixes:     ps,
	})
	if err != nil {
		t.Fatalf("identity.Load: %v", err)
	}
	return s
}

func version(t *testing.T, from time.Time, text string) Version {
	t.Helper()
	f, err := robots.Parse(strings.NewReader(text))
	if err != nil {
		t.Fatalf("robots.Parse: %v", err)
	}
	return Version{From: from, Source: "robots." + from.Format("2006-01-02") + ".txt", File: f}
}

func gptbotSnapshots(t *testing.T) []identity.Snapshot {
	t.Helper()
	return []identity.Snapshot{
		testSnapshot(t, "OpenAI", []string{"GPTBot"}, "https://openai.com/gptbot.json", november1, "192.0.2.0/25"),
		testSnapshot(t, "OpenAI", []string{"ChatGPT-User"}, "https://openai.com/chatgpt-user.json", november1, "2001:db8::/32"),
	}
}

func run(t *testing.T, log string, opts Options) Report {
	t.Helper()
	lines, errs := Read(strings.NewReader(log))
	if len(errs) != 0 {
		t.Fatalf("errors reading the fixture: %v", errs)
	}
	if opts.Now.IsZero() {
		opts.Now = audited
	}
	return Run(context.Background(), lines, opts)
}

func clf(ip, when, path, agent string) string {
	return ip + ` - - [` + when + `] "GET ` + path + ` HTTP/1.1" 200 10 "-" "` + agent + `"`
}

func TestEveryNamedTokenLandsInOneBucketAndTheCountsStayApart(t *testing.T) {
	log := strings.Join([]string{
		clf("192.0.2.10", "01/Nov/2026:06:30:00 +0000", "/public", "GPTBot/1.2"),
		clf("192.0.2.10", "01/Nov/2026:06:31:00 +0000", "/private", "GPTBot/1.2"),
		clf("192.0.2.200", "01/Nov/2026:06:32:00 +0000", "/private", "GPTBot/1.2"),
		`{"clientIP":"2001:db8::1","userAgent":"ChatGPT-User/1.0","clientRequestPath":"/private","edgeResponseStatus":200,"datetime":"2026-11-01T06:33:00Z"}`,
		clf("192.0.2.10", "01/Nov/2026:06:34:00 +0000", "/public", "curl/8.4.0"),
		"",
	}, "\n")

	rep := run(t, log, Options{
		Snapshots: gptbotSnapshots(t),
		Robots:    []Version{version(t, november1, privateDisallowed)},
	})

	want := Counts{Compliant: 1, Violating: 1, UserInitiated: 1, Claimant: 1}
	if rep.Counts != want {
		t.Errorf("counts = %+v, want %+v", rep.Counts, want)
	}
	if rep.Unnamed != 1 {
		t.Errorf("unnamed = %d, want the line naming no published token", rep.Unnamed)
	}
	buckets := []Bucket{BucketCompliant, BucketViolating, BucketClaimant, BucketUserInitiated}
	if len(rep.Results) != len(buckets) {
		t.Fatalf("results = %d, want one per line that named a token", len(rep.Results))
	}
	for i, want := range buckets {
		if rep.Results[i].Bucket != want {
			t.Errorf("line %d landed in %v, want %v: %+v", rep.Results[i].Line.Number, rep.Results[i].Bucket, want, rep.Results[i].Reasons)
		}
	}
	if len(rep.Tokens) != 2 || rep.Tokens[0].Token != "ChatGPT-User" || rep.Tokens[1].Token != "GPTBot" {
		t.Fatalf("tokens = %+v, want a row per token", rep.Tokens)
	}
	gptbot := rep.Tokens[1].Counts
	if gptbot != (Counts{Compliant: 1, Violating: 1, Claimant: 1}) {
		t.Errorf("GPTBot counts = %+v, want its own three lines kept apart", gptbot)
	}
}

func TestClaimantNamesTheRangesItWasOutside(t *testing.T) {
	rep := run(t, clf("192.0.2.200", "01/Nov/2026:06:30:00 +0000", "/private", "GPTBot/1.2")+"\n", Options{
		Snapshots: gptbotSnapshots(t),
		Robots:    []Version{version(t, november1, privateDisallowed)},
	})
	res := rep.Results[0]
	if res.Bucket != BucketClaimant || res.Verified {
		t.Fatalf("result = %+v, want an unverified claimant", res)
	}
	if rep.Counts.Violating != 0 {
		t.Error("a claimant was counted as a violation: an unproven name violates nothing of the site's")
	}
	if !hasReason(res.Reasons, ReasonClaimant) || !hasReason(res.Reasons, identity.ReasonOutOfRange) {
		t.Errorf("reasons = %+v, want the range it was outside of", res.Reasons)
	}
}

func TestLineOlderThanEverySnapshotGetsNoVerdict(t *testing.T) {
	rep := run(t, clf("192.0.2.10", "29/Oct/2026:06:30:00 +0000", "/private", "GPTBot/1.2")+"\n", Options{
		Snapshots: gptbotSnapshots(t),
		Robots:    []Version{version(t, november1, privateDisallowed)},
	})
	res := rep.Results[0]
	if res.Bucket != BucketUnsettled || rep.Counts.Unsettled != 1 {
		t.Fatalf("result = %+v, want no verdict at all", res)
	}
	if !hasReason(res.Reasons, ReasonSnapshotAfterRequest) {
		t.Errorf("reasons = %+v, want %q", res.Reasons, ReasonSnapshotAfterRequest)
	}
	if rep.Counts.Claimant != 0 || rep.Counts.Violating != 0 {
		t.Errorf("counts = %+v, want a missing record read as a missing record", rep.Counts)
	}
}

func TestComplianceIsJudgedAgainstTheVersionInForce(t *testing.T) {
	log := strings.Join([]string{
		clf("192.0.2.10", "02/Nov/2026:06:30:00 +0000", "/private", "GPTBot/1.2"),
		clf("192.0.2.10", "06/Nov/2026:06:30:00 +0000", "/private", "GPTBot/1.2"),
		"",
	}, "\n")

	rep := run(t, log, Options{
		Snapshots: []identity.Snapshot{
			testSnapshot(t, "OpenAI", []string{"GPTBot"}, "https://openai.com/gptbot.json", november1, "192.0.2.0/25"),
			testSnapshot(t, "OpenAI", []string{"GPTBot"}, "https://openai.com/gptbot.json", november5, "192.0.2.0/25"),
		},
		Robots: []Version{
			version(t, november1, "User-agent: *\nAllow: /\n"),
			version(t, november5, privateDisallowed),
		},
	})

	if rep.Counts != (Counts{Compliant: 1, Violating: 1}) {
		t.Fatalf("counts = %+v, want the earlier fetch compliant and the later one violating", rep.Counts)
	}
	if got := rep.Results[0].RobotsFrom; !got.Equal(november1) {
		t.Errorf("first line read against the version of %s, want %s", got, november1)
	}
	if got := rep.Results[1].RobotsFrom; !got.Equal(november5) {
		t.Errorf("second line read against the version of %s, want %s", got, november5)
	}
	if rep.Results[1].RuleLine != 2 {
		t.Errorf("rule line = %d, want the line the disallow was read from", rep.Results[1].RuleLine)
	}
}

func TestVerifiedUserInitiatedIsNeitherCompliantNorViolating(t *testing.T) {
	const log = `{"clientIP":"2001:db8::1","userAgent":"ChatGPT-User/1.0","clientRequestPath":"/private","edgeResponseStatus":200,"datetime":"2026-11-01T06:30:00Z"}`
	rep := run(t, log+"\n", Options{
		Snapshots: gptbotSnapshots(t),
		Robots:    []Version{version(t, november1, privateDisallowed)},
	})
	res := rep.Results[0]
	if res.Bucket != BucketUserInitiated || !res.Verified {
		t.Fatalf("result = %+v, want a verified user-initiated fetch", res)
	}
	if rep.Counts.Violating != 0 || rep.Counts.Compliant != 0 {
		t.Errorf("counts = %+v, want the disallowed path weighed as neither", rep.Counts)
	}
	if !hasReason(res.Reasons, ReasonRobotsMayNotApply) {
		t.Errorf("reasons = %+v, want the vendor's own account of robots.txt", res.Reasons)
	}
}

func TestTokenNoRequestIsSentUnderIsAClaimant(t *testing.T) {
	rep := run(t, clf("192.0.2.10", "01/Nov/2026:06:30:00 +0000", "/private", "Google-Extended/1.0")+"\n", Options{
		Robots: []Version{version(t, november1, privateDisallowed)},
	})
	res := rep.Results[0]
	if res.Bucket != BucketClaimant {
		t.Fatalf("result = %+v, want a claimant: no request is ever sent under the token", res)
	}
	if !hasReason(res.Reasons, ReasonNeverFetches) {
		t.Errorf("reasons = %+v, want %q", res.Reasons, ReasonNeverFetches)
	}
}

type stubResolver struct {
	names map[string][]string
	hosts map[string][]string
}

func (r stubResolver) LookupAddr(_ context.Context, addr string) ([]string, error) {
	return r.names[addr], nil
}

func (r stubResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	addrs, ok := r.hosts[host]
	if !ok {
		return nil, errors.New("no such host")
	}
	return addrs, nil
}

func TestFCrDNSIsLabelledAsDoneAtAuditTime(t *testing.T) {
	const name = "crawl-192-0-2-200.googlebot.com"
	rep := run(t, clf("192.0.2.200", "01/Nov/2026:06:30:00 +0000", "/public", "Googlebot/2.1")+"\n", Options{
		Snapshots: []identity.Snapshot{
			testSnapshot(t, "Google", []string{"Googlebot"}, "https://developers.google.com/static/crawling/ipranges/common-crawlers.json", november1, "192.0.2.0/25"),
		},
		Robots: []Version{version(t, november1, privateDisallowed)},
		Resolver: stubResolver{
			names: map[string][]string{"192.0.2.200": {name + "."}},
			hosts: map[string][]string{name: {"192.0.2.200"}},
		},
	})
	res := rep.Results[0]
	if res.Bucket != BucketCompliant || res.Evidence != "fcrdns" {
		t.Fatalf("result = %+v, want the address verified by reverse dns outside the snapshot", res)
	}
	message := ""
	for _, r := range res.Reasons {
		if r.Kind == ReasonFCrDNSAtAuditTime {
			message = r.Message
		}
	}
	if message == "" {
		t.Fatalf("reasons = %+v, want the lookup labelled %q", res.Reasons, ReasonFCrDNSAtAuditTime)
	}
	if !strings.Contains(message, stamp(audited)) || !strings.Contains(message, "2026-11-01T06:30:00Z") {
		t.Errorf("message = %q, want both the audit time and the time of the request", message)
	}
}

func TestTextPrintsTheCountsAndPerTokenRowsAndNoTotal(t *testing.T) {
	rep := run(t, clf("192.0.2.10", "01/Nov/2026:06:30:00 +0000", "/private", "GPTBot/1.2")+"\n", Options{
		Snapshots: gptbotSnapshots(t),
		Robots:    []Version{version(t, november1, privateDisallowed)},
	})
	got := Text(rep)
	for _, want := range []string{
		"verified compliant",
		"verified violating",
		"verified user-initiated",
		"claimant",
		"kept apart",
		"GPTBot",
		"OpenAI",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output = %q, want it to carry %q", got, want)
		}
	}
	if strings.Contains(strings.ToLower(got), "total") {
		t.Errorf("output = %q, want no total of buckets that answer different questions", got)
	}
}

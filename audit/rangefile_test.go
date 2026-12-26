package audit

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/polycratia/crawlwarrant/robots"
)

func TestSnapshotHoldingThePublishedFileDecidesLines(t *testing.T) {
	snapshots, err := ParseSnapshots(strings.NewReader(`[{
  "operator": "OpenAI",
  "tokens": ["GPTBot"],
  "url": "https://openai.com/gptbot.json",
  "fetchedAt": "2026-11-01T06:00:00Z",
  "file": {
    "creationTime": "2026-10-30T15:00:00.000000",
    "prefixes": [{"ipv4Prefix": "192.0.2.0/28"}, {"ipv6Prefix": "2001:db8::/64"}]
  }
}]`))
	if err != nil {
		t.Fatalf("ParseSnapshots: %v", err)
	}
	if want := time.Date(2026, time.October, 30, 15, 0, 0, 0, time.UTC); !snapshots[0].CreationTime.Equal(want) {
		t.Errorf("creation time = %s, want %s", snapshots[0].CreationTime, want)
	}

	policy := robots.FromFetch(robots.Outcome{Status: 200, Body: []byte("User-agent: GPTBot\nDisallow: /private\n")})
	at := time.Date(2026, time.November, 1, 6, 30, 0, 0, time.UTC)
	opts := Options{
		Snapshots: snapshots,
		Robots:    []Version{{From: at.Add(-time.Hour), Source: "robots.txt", File: policy.File}},
		Now:       at,
	}
	cases := []struct {
		ip   string
		path string
		want Bucket
	}{
		{"192.0.2.10", "/public", BucketCompliant},
		{"2001:db8::1", "/private/report", BucketViolating},
		{"198.51.100.7", "/public", BucketClaimant},
	}
	for _, c := range cases {
		line := Line{IP: netip.MustParseAddr(c.ip), Time: at, Path: c.path, UserAgent: "GPTBot/1.2"}
		rep := Run(context.Background(), []Line{line}, opts)
		if len(rep.Results) != 1 {
			t.Fatalf("%s %s: %d results, want 1", c.ip, c.path, len(rep.Results))
		}
		if got := rep.Results[0]; got.Bucket != c.want {
			t.Errorf("%s %s: bucket = %v, want %v: %+v", c.ip, c.path, got.Bucket, c.want, got.Reasons)
		}
	}
}

func TestSnapshotRefusesAnUnusablePublishedFile(t *testing.T) {
	cases := []struct {
		name    string
		members string
		want    string
	}{
		{"file and prefixes", `"prefixes": ["192.0.2.0/28"], "file": {"prefixes": [{"ipv4Prefix": "192.0.2.0/28"}]}`, "not both"},
		{"file and creationTime", `"creationTime": "2026-10-30", "file": {"prefixes": [{"ipv4Prefix": "192.0.2.0/28"}]}`, "not both"},
		{"file with no prefix", `"file": {"prefixes": []}`, "lists no prefix"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			doc := `[{"operator": "OpenAI", "tokens": ["GPTBot"], "url": "https://openai.com/gptbot.json", "fetchedAt": "2026-11-01", ` + c.members + `}]`
			_, err := ParseSnapshots(strings.NewReader(doc))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("ParseSnapshots error = %v, want one saying %q", err, c.want)
			}
		})
	}
}

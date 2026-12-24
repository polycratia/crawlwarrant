package audit

import (
	"errors"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/polycratia/crawlwarrant/identity"
)

const objectSnapshots = `{"snapshots":[{"operator":"OpenAI","tokens":["GPTBot"],"url":"https://openai.com/gptbot.json","creationTime":"2026-10-31T23:00:00Z","fetchedAt":"2026-11-01T00:00:00Z","maxAge":"72h","prefixes":["192.0.2.0/25"]}]}`

const listSnapshots = `[{"operator":"OpenAI","tokens":["GPTBot"],"url":"https://openai.com/gptbot.json","fetchedAt":"2026-11-01","prefixes":["192.0.2.0/25"]}]`

func TestParseSnapshotsReadsAListOrAnObject(t *testing.T) {
	for name, text := range map[string]string{"object": objectSnapshots, "list": listSnapshots} {
		t.Run(name, func(t *testing.T) {
			snaps, err := ParseSnapshots(strings.NewReader(text))
			if err != nil {
				t.Fatalf("ParseSnapshots: %v", err)
			}
			if len(snaps) != 1 {
				t.Fatalf("snapshots = %d, want the one the file lists", len(snaps))
			}
			s := snaps[0]
			if s.Operator != "OpenAI" || len(s.Tokens) != 1 || len(s.Prefixes) != 1 {
				t.Errorf("snapshot = %+v, want the operator, its token and its prefix", s)
			}
			if !s.FetchedAt.Equal(time.Date(2026, time.November, 1, 0, 0, 0, 0, time.UTC)) {
				t.Errorf("fetchedAt = %s, want 2026-11-01", s.FetchedAt)
			}
			if s.MaxAge <= 0 {
				t.Errorf("maxAge = %s, want the limit a match is read under", s.MaxAge)
			}
		})
	}
}

func TestParseSnapshotsKeepsWhatTheFileSaysAndDefaultsTheRest(t *testing.T) {
	given, err := ParseSnapshots(strings.NewReader(objectSnapshots))
	if err != nil {
		t.Fatalf("ParseSnapshots: %v", err)
	}
	if given[0].MaxAge != 72*time.Hour {
		t.Errorf("maxAge = %s, want the 72h the file gave", given[0].MaxAge)
	}
	if want := time.Date(2026, time.October, 31, 23, 0, 0, 0, time.UTC); !given[0].CreationTime.Equal(want) {
		t.Errorf("creationTime = %s, want %s", given[0].CreationTime, want)
	}

	omitted, err := ParseSnapshots(strings.NewReader(listSnapshots))
	if err != nil {
		t.Fatalf("ParseSnapshots: %v", err)
	}
	if omitted[0].MaxAge != identity.DefaultMaxAge {
		t.Errorf("maxAge = %s, want the default %s", omitted[0].MaxAge, identity.DefaultMaxAge)
	}
	if !omitted[0].CreationTime.IsZero() {
		t.Errorf("creationTime = %s, want the zero time: the file gave none, and a guess would pass for the operator's own date", omitted[0].CreationTime)
	}
}

func TestParseSnapshotsToleratesHandWrittenSpacing(t *testing.T) {
	const text = "\r\n\t " + `[{"operator":"OpenAI","tokens":["GPTBot"],"url":"https://openai.com/gptbot.json","fetchedAt":" 2026-11-01T02:00:00+02:00 ","prefixes":[" 192.0.2.0/25 ","2001:db8::/32"]}]`
	snaps, err := ParseSnapshots(strings.NewReader(text))
	if err != nil {
		t.Fatalf("ParseSnapshots: %v", err)
	}
	if len(snaps) != 1 || len(snaps[0].Prefixes) != 2 {
		t.Fatalf("snapshots = %+v, want one with both prefixes", snaps)
	}
	if got := snaps[0].Prefixes[0].String(); got != "192.0.2.0/25" {
		t.Errorf("first prefix = %s, want 192.0.2.0/25", got)
	}
	if want := time.Date(2026, time.November, 1, 0, 0, 0, 0, time.UTC); !snaps[0].FetchedAt.Equal(want) {
		t.Errorf("fetchedAt = %s, want the moment %s its offset spells out", snaps[0].FetchedAt, want)
	}
}

func TestParseSnapshotsRefusals(t *testing.T) {
	cases := []struct {
		name string
		text string
		want string
	}{
		{"an empty file", ``, "JSON"},
		{"a list cut short", `[{"operator":"OpenAI"`, "JSON"},
		{"an object cut short", `{"snapshots":[`, "JSON"},
		{"an empty list", `[]`, "lists no snapshot"},
		{"an empty list in an object", `{"snapshots":[]}`, "lists no snapshot"},
		{"an object that is one bare snapshot", `{"operator":"OpenAI","tokens":["GPTBot"]}`, "lists no snapshot"},
		{"no tokens", `[{"operator":"OpenAI","url":"https://openai.com/gptbot.json","fetchedAt":"2026-11-01"}]`, "product tokens"},
		{"no url", `[{"operator":"OpenAI","tokens":["GPTBot"],"fetchedAt":"2026-11-01"}]`, "URL"},
		{"an unreadable fetchedAt", `[{"tokens":["GPTBot"],"url":"https://openai.com/gptbot.json","fetchedAt":"yesterday"}]`, "fetchedAt"},
		{"an unreadable creationTime", `[{"tokens":["GPTBot"],"url":"https://openai.com/gptbot.json","fetchedAt":"2026-11-01","creationTime":"01/11/2026"}]`, "creationTime"},
		{"a maxAge that is no duration", `[{"tokens":["GPTBot"],"url":"https://openai.com/gptbot.json","fetchedAt":"2026-11-01","maxAge":"3 days"}]`, "maxAge"},
		{"an address with no prefix length", `[{"tokens":["GPTBot"],"url":"https://openai.com/gptbot.json","fetchedAt":"2026-11-01","prefixes":["192.0.2.10"]}]`, `prefix "192.0.2.10"`},
		{"a prefix longer than the address", `[{"tokens":["GPTBot"],"url":"https://openai.com/gptbot.json","fetchedAt":"2026-11-01","prefixes":["192.0.2.0/33"]}]`, `prefix "192.0.2.0/33"`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			snaps, err := ParseSnapshots(strings.NewReader(c.text))
			if err == nil {
				t.Fatalf("snapshots = %+v and no error, want the file refused", snaps)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("error = %v, want it to mention %q", err, c.want)
			}
		})
	}
}

func TestParseSnapshotsNamesTheSnapshotItRefused(t *testing.T) {
	const text = `[
		{"operator":"OpenAI","tokens":["GPTBot"],"url":"https://openai.com/gptbot.json","fetchedAt":"2026-11-01","prefixes":["192.0.2.0/25"]},
		{"operator":"OpenAI","tokens":["GPTBot"],"url":"https://openai.com/gptbot.json","fetchedAt":"2026-11-02","prefixes":["nowhere"]}
	]`
	snaps, err := ParseSnapshots(strings.NewReader(text))
	if err == nil {
		t.Fatal("no error, want the second snapshot refused")
	}
	if !strings.Contains(err.Error(), "snapshot 2") {
		t.Errorf("error = %v, want it to name snapshot 2", err)
	}
	if snaps != nil {
		t.Errorf("snapshots = %+v, want none: an audit against half the material would read as a whole one", snaps)
	}
}

func TestParseSnapshotsReturnsTheReadFailure(t *testing.T) {
	failure := errors.New("disk gone")
	if _, err := ParseSnapshots(iotest.ErrReader(failure)); !errors.Is(err, failure) {
		t.Fatalf("error = %v, want it to be %v", err, failure)
	}
}

func TestParseSnapshotsRefusesACloudProviderRangeList(t *testing.T) {
	cases := []struct {
		name string
		text string
	}{
		{"at the published URL", `[{"operator":"AWS","tokens":["GPTBot"],"url":"https://ip-ranges.amazonaws.com/ip-ranges.json","fetchedAt":"2026-11-01T00:00:00Z","prefixes":["192.0.2.0/24"]}]`},
		{"behind a redirect", `[{"operator":"OpenAI","tokens":["GPTBot"],"url":"https://openai.com/gptbot.json","finalURL":"https://www.gstatic.com/ipranges/cloud.json","fetchedAt":"2026-11-01T00:00:00Z","prefixes":["192.0.2.0/24"]}]`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := ParseSnapshots(strings.NewReader(c.text)); !errors.Is(err, identity.ErrCloudRangeList) {
				t.Fatalf("error = %v, want it to be %v", err, identity.ErrCloudRangeList)
			}
		})
	}
}

func TestParseSnapshotsNeedsTheDateTheFileWasRead(t *testing.T) {
	const text = `[{"operator":"OpenAI","tokens":["GPTBot"],"url":"https://openai.com/gptbot.json","prefixes":["192.0.2.0/25"]}]`
	_, err := ParseSnapshots(strings.NewReader(text))
	if err == nil {
		t.Fatal("no error, want the day the ranges were read demanded")
	}
	if !strings.Contains(err.Error(), "fetchedAt") {
		t.Errorf("error = %v, want it to name the field", err)
	}
}

func TestDatedReadsTheDateFromTheSpecOrTheName(t *testing.T) {
	want := time.Date(2026, time.November, 1, 0, 0, 0, 0, time.UTC)
	cases := []struct{ spec, path string }{
		{"2026-11-01=/tmp/old.txt", "/tmp/old.txt"},
		{"2026-11-01T00:00:00Z=/tmp/old.txt", "/tmp/old.txt"},
		{"versions/robots.2026-11-01.txt", "versions/robots.2026-11-01.txt"},
		{"robots-2026-11-01", "robots-2026-11-01"},
		// The date given outright wins over the one in the name.
		{"2026-11-01=robots.2026-12-24.txt", "robots.2026-12-24.txt"},
		// Only the first = separates the date from the path.
		{"2026-11-01=site=a.txt", "site=a.txt"},
		// An = that follows no date belongs to the path.
		{"site=a/robots.2026-11-01.txt", "site=a/robots.2026-11-01.txt"},
	}
	for _, c := range cases {
		from, path, err := Dated(c.spec)
		if err != nil {
			t.Fatalf("Dated(%q): %v", c.spec, err)
		}
		if !from.Equal(want) || path != c.path {
			t.Errorf("Dated(%q) = (%s, %q), want (%s, %q)", c.spec, from, path, want, c.path)
		}
	}
}

func TestDatedRefusesAVersionItCannotPlaceInTime(t *testing.T) {
	cases := []struct{ name, spec string }{
		{"no date at all", "robots.txt"},
		{"an empty spec", ""},
		{"a date and no file", "2026-11-01="},
		{"nothing before the =", "=robots.txt"},
		{"a day the month does not have", "robots.2026-02-30.txt"},
		{"a month the year does not have", "2026-13-01=robots.txt"},
		{"a date only the directory carries", "2026-11-01/robots.txt"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if from, path, err := Dated(c.spec); err == nil {
				t.Errorf("Dated(%q) = (%s, %q) and no error, want a version to carry the day it took effect and a file to read", c.spec, from, path)
			}
		})
	}
}

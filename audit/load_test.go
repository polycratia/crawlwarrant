package audit

import (
	"errors"
	"strings"
	"testing"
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

func TestParseSnapshotsRefusesACloudProviderRangeList(t *testing.T) {
	const text = `[{"operator":"AWS","tokens":["GPTBot"],"url":"https://ip-ranges.amazonaws.com/ip-ranges.json","fetchedAt":"2026-11-01T00:00:00Z","prefixes":["192.0.2.0/24"]}]`
	if _, err := ParseSnapshots(strings.NewReader(text)); !errors.Is(err, identity.ErrCloudRangeList) {
		t.Fatalf("error = %v, want it to be %v", err, identity.ErrCloudRangeList)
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
	if _, _, err := Dated("robots.txt"); err == nil {
		t.Error("Dated(\"robots.txt\") = no error, want a version to carry the day it took effect")
	}
}

package identity

import (
	"net/netip"
	"slices"
	"testing"
	"time"
)

func TestParseRangeFileReadsThePublishedForm(t *testing.T) {
	file, err := ParseRangeFile([]byte(`{
  "creationTime": "2026-10-30T15:00:00.123456",
  "prefixes": [
    {"ipv4Prefix": "192.0.2.0/28"},
    {"ipv6Prefix": "2001:db8::/64"}
  ]
}`))
	if err != nil {
		t.Fatalf("ParseRangeFile: %v", err)
	}
	wantTime := time.Date(2026, time.October, 30, 15, 0, 0, 123456000, time.UTC)
	if !file.CreationTime.Equal(wantTime) {
		t.Errorf("creation time = %s, want %s", file.CreationTime, wantTime)
	}
	want := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/28"), netip.MustParsePrefix("2001:db8::/64")}
	if !slices.Equal(file.Prefixes, want) {
		t.Errorf("prefixes = %v, want %v", file.Prefixes, want)
	}
}

func TestParseRangeFileCreationTimeForms(t *testing.T) {
	cases := []struct {
		name   string
		member string
		want   time.Time
	}{
		{"absent", ``, time.Time{}},
		{"utc", `"creationTime": "2026-10-30T15:00:00Z",`, time.Date(2026, time.October, 30, 15, 0, 0, 0, time.UTC)},
		{"offset", `"creationTime": "2026-10-30T15:00:00+02:00",`, time.Date(2026, time.October, 30, 13, 0, 0, 0, time.UTC)},
		{"no zone", `"creationTime": "2026-10-30T15:00:00",`, time.Date(2026, time.October, 30, 15, 0, 0, 0, time.UTC)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			file, err := ParseRangeFile([]byte(`{` + c.member + `"prefixes": [{"ipv4Prefix": "192.0.2.0/28"}]}`))
			if err != nil {
				t.Fatalf("ParseRangeFile: %v", err)
			}
			if !file.CreationTime.Equal(c.want) {
				t.Errorf("creation time = %s, want %s", file.CreationTime, c.want)
			}
		})
	}
}

func TestParseRangeFileRefusesWhatItCannotRead(t *testing.T) {
	cases := []struct {
		name string
		doc  string
	}{
		{"not json", `<html>`},
		{"no prefixes", `{"creationTime": "2026-10-30T15:00:00Z"}`},
		{"empty prefixes", `{"prefixes": []}`},
		{"unknown entry", `{"prefixes": [{"ipv4Prefix": "192.0.2.0/28"}, {"cidr": "198.51.100.0/24"}]}`},
		{"bad prefix", `{"prefixes": [{"ipv4Prefix": "192.0.2.0"}]}`},
		{"v6 under ipv4Prefix", `{"prefixes": [{"ipv4Prefix": "2001:db8::/64"}]}`},
		{"v4 under ipv6Prefix", `{"prefixes": [{"ipv6Prefix": "192.0.2.0/28"}]}`},
		{"bad creation time", `{"creationTime": "yesterday", "prefixes": [{"ipv4Prefix": "192.0.2.0/28"}]}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if file, err := ParseRangeFile([]byte(c.doc)); err == nil {
				t.Errorf("ParseRangeFile = %+v, want a refusal", file)
			}
		})
	}
}

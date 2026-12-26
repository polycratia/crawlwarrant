package identity

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

// zonelessLayout is the creationTime form several operators publish: a moment
// with no zone, read here as UTC.
const zonelessLayout = "2006-01-02T15:04:05"

// RangeFile is what a published range document says, before anything is
// recorded about where and when it was fetched.
type RangeFile struct {
	CreationTime time.Time      // zero when the document carried none
	Prefixes     []netip.Prefix // ranges in the order the document lists them
}

// ParseRangeFile reads the JSON document operators publish crawler ranges in:
// an optional creationTime and a list of prefixes, each under ipv4Prefix or
// ipv6Prefix. An entry that cannot be read refuses the whole document, because
// a range dropped in silence would turn the crawler behind it into a claimant.
func ParseRangeFile(data []byte) (RangeFile, error) {
	var doc struct {
		CreationTime string `json:"creationTime"`
		Prefixes     []struct {
			IPv4 string `json:"ipv4Prefix"`
			IPv6 string `json:"ipv6Prefix"`
		} `json:"prefixes"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return RangeFile{}, fmt.Errorf("identity: range file: %w", err)
	}
	if len(doc.Prefixes) == 0 {
		return RangeFile{}, errors.New("identity: range file: the document lists no prefix")
	}
	var file RangeFile
	if doc.CreationTime != "" {
		at, err := parseCreationTime(doc.CreationTime)
		if err != nil {
			return RangeFile{}, err
		}
		file.CreationTime = at
	}
	for i, entry := range doc.Prefixes {
		if entry.IPv4 == "" && entry.IPv6 == "" {
			return RangeFile{}, fmt.Errorf("identity: range file: entry %d gives neither ipv4Prefix nor ipv6Prefix", i+1)
		}
		if entry.IPv4 != "" {
			p, err := netip.ParsePrefix(entry.IPv4)
			if err != nil {
				return RangeFile{}, fmt.Errorf("identity: range file: entry %d: %w", i+1, err)
			}
			if !p.Addr().Is4() {
				return RangeFile{}, fmt.Errorf("identity: range file: entry %d: ipv4Prefix %q is not an IPv4 prefix", i+1, entry.IPv4)
			}
			file.Prefixes = append(file.Prefixes, p)
		}
		if entry.IPv6 != "" {
			p, err := netip.ParsePrefix(entry.IPv6)
			if err != nil {
				return RangeFile{}, fmt.Errorf("identity: range file: entry %d: %w", i+1, err)
			}
			if !p.Addr().Is6() {
				return RangeFile{}, fmt.Errorf("identity: range file: entry %d: ipv6Prefix %q is not an IPv6 prefix", i+1, entry.IPv6)
			}
			file.Prefixes = append(file.Prefixes, p)
		}
	}
	return file, nil
}

func parseCreationTime(text string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339Nano, zonelessLayout} {
		if at, err := time.Parse(layout, text); err == nil {
			return at.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("identity: range file: creationTime %q is not a timestamp this package reads", text)
}

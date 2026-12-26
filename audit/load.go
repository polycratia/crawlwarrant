package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"github.com/polycratia/crawlwarrant/identity"
)

// dayLayout is the date a dated robots.txt carries and the shortest form a
// snapshot file may write a moment in.
const dayLayout = "2006-01-02"

// snapshotFile is the object form of a snapshot file, holding the list under
// "snapshots". A bare list is read too.
type snapshotFile struct {
	Snapshots []jsonSnapshot `json:"snapshots"`
}

// jsonSnapshot is one recorded fetch of a range file as a supplied file writes
// it. Times are RFC 3339 or a bare date and maxAge is a Go duration, so the
// file stays readable by hand. File holds the operator's document exactly as it
// was served, in place of creationTime and prefixes copied out of it.
type jsonSnapshot struct {
	Operator     string          `json:"operator"`
	Tokens       []string        `json:"tokens"`
	URL          string          `json:"url"`
	FinalURL     string          `json:"finalURL"`
	CreationTime string          `json:"creationTime"`
	FetchedAt    string          `json:"fetchedAt"`
	MaxAge       string          `json:"maxAge"`
	Prefixes     []string        `json:"prefixes"`
	File         json.RawMessage `json:"file"`
}

// ParseSnapshots reads the recorded fetches of the range files operators
// publish, as either a JSON list of snapshots or an object holding that list
// under "snapshots". The ranges of each are given as "prefixes", or as "file"
// holding the published document unchanged. Every one goes through
// identity.Load, so a general cloud provider range list is refused here rather
// than left to verify requests it cannot speak for.
func ParseSnapshots(r io.Reader) ([]identity.Snapshot, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	var raw []jsonSnapshot
	if trimmed := bytes.TrimLeft(data, " \t\r\n"); len(trimmed) > 0 && trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &raw); err != nil {
			return nil, err
		}
	} else {
		var file snapshotFile
		if err := json.Unmarshal(data, &file); err != nil {
			return nil, err
		}
		raw = file.Snapshots
	}
	if len(raw) == 0 {
		return nil, errors.New("the file lists no snapshot: an address decides nothing without the ranges published at the time")
	}
	out := make([]identity.Snapshot, 0, len(raw))
	for i, j := range raw {
		s, err := j.snapshot()
		if err != nil {
			return nil, fmt.Errorf("snapshot %d: %w", i+1, err)
		}
		out = append(out, s)
	}
	return out, nil
}

func (j jsonSnapshot) snapshot() (identity.Snapshot, error) {
	if len(j.Tokens) == 0 {
		return identity.Snapshot{}, errors.New("a snapshot names the product tokens the operator publishes the file for")
	}
	s := identity.Snapshot{Operator: j.Operator, Tokens: j.Tokens, URL: j.URL, FinalURL: j.FinalURL}
	fetchedAt, err := parseStamp(j.FetchedAt)
	if err != nil {
		return identity.Snapshot{}, fmt.Errorf("fetchedAt: %w", err)
	}
	s.FetchedAt = fetchedAt
	if len(j.File) > 0 {
		if j.CreationTime != "" || len(j.Prefixes) > 0 {
			return identity.Snapshot{}, errors.New("a snapshot gives either file or its own creationTime and prefixes, not both")
		}
		file, err := identity.ParseRangeFile(j.File)
		if err != nil {
			return identity.Snapshot{}, fmt.Errorf("file: %w", err)
		}
		s.CreationTime, s.Prefixes = file.CreationTime, file.Prefixes
	}
	if j.CreationTime != "" {
		at, err := parseStamp(j.CreationTime)
		if err != nil {
			return identity.Snapshot{}, fmt.Errorf("creationTime: %w", err)
		}
		s.CreationTime = at
	}
	if j.MaxAge != "" {
		d, err := time.ParseDuration(j.MaxAge)
		if err != nil {
			return identity.Snapshot{}, fmt.Errorf("maxAge: %w", err)
		}
		s.MaxAge = d
	}
	for _, p := range j.Prefixes {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(p))
		if err != nil {
			return identity.Snapshot{}, fmt.Errorf("prefix %q: %w", p, err)
		}
		s.Prefixes = append(s.Prefixes, prefix)
	}
	return identity.Load(s)
}

// Dated splits the way a dated robots.txt is supplied into the moment that
// version took effect and the path to read it from: either "<date>=<path>", or
// a path whose name carries the date, as "robots.2026-11-01.txt" does. A file
// with no date anywhere is refused, because a version with no date cannot be
// read against the requests of its own time.
func Dated(spec string) (time.Time, string, error) {
	if i := strings.IndexByte(spec, '='); i > 0 {
		if from, err := parseStamp(spec[:i]); err == nil {
			path := spec[i+1:]
			if path == "" {
				return time.Time{}, "", fmt.Errorf("%q names a date and no file", spec)
			}
			return from, path, nil
		}
	}
	if from, ok := dateInName(spec); ok {
		return from, spec, nil
	}
	return time.Time{}, "", fmt.Errorf("%q carries no date: a robots.txt version is read against the requests of its own time, so it is given as <date>=<path> or as a path named like robots.2026-11-01.txt", spec)
}

// dateInName returns the first date the last element of a path spells out.
func dateInName(path string) (time.Time, bool) {
	base := filepath.Base(path)
	for i := 0; i+len(dayLayout) <= len(base); i++ {
		if at, err := time.Parse(dayLayout, base[i:i+len(dayLayout)]); err == nil {
			return at, true
		}
	}
	return time.Time{}, false
}

func parseStamp(text string) (time.Time, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return time.Time{}, errors.New("no date given")
	}
	for _, layout := range []string{time.RFC3339Nano, dayLayout} {
		if at, err := time.Parse(layout, text); err == nil {
			return at, nil
		}
	}
	return time.Time{}, fmt.Errorf("%q is neither RFC 3339 nor a bare %s date", text, dayLayout)
}

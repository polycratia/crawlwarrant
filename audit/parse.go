// Package audit reads access logs and places every line that names a
// published crawler token into one of four buckets that are never summed: a
// verified fetch the site allowed, a verified fetch it refused, a verified
// fetch whose vendor publishes that robots.txt may not apply to it, and a
// claimant that named a vendor token from outside the vendor's ranges.
package audit

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// MaxLineBytes is the longest log line Read reads. A longer one is reported
// and skipped.
const MaxLineBytes = 1 << 20

// clfTime is the time Combined Log Format writes between brackets.
const clfTime = "02/Jan/2006:15:04:05 -0700"

// Line is one request read from a log, in the terms an audit needs: when it
// arrived, the address it came from, the token it named, the path it asked for
// and the status the site answered.
type Line struct {
	Number    int        `json:"number"`
	Time      time.Time  `json:"time"`
	IP        netip.Addr `json:"ip"`
	UserAgent string     `json:"userAgent"`
	Path      string     `json:"path"`
	Status    int        `json:"status"`
}

// ParseError is a line that could not be read, with the number it was read
// from so a caller can point at it.
type ParseError struct {
	Number int
	Raw    string
	Err    error
}

func (e *ParseError) Error() string { return fmt.Sprintf("line %d: %v", e.Number, e.Err) }

func (e *ParseError) Unwrap() error { return e.Err }

// Read reads a log of either shape: a line beginning with '{' is read as a
// JSON object, anything else as Combined Log Format. The brackets and trailing
// commas of a JSON array are skipped, so a Cloudflare export reads whether it
// was written as one array or as a line per request. A line that cannot be
// read travels back as an error rather than stopping the audit, a line past
// MaxLineBytes included: it is skipped to its end and the lines after it are
// still read.
func Read(r io.Reader) ([]Line, []error) {
	br := bufio.NewReaderSize(r, 64<<10)
	var (
		lines []Line
		errs  []error
	)
	for n := 1; ; n++ {
		raw, tooLong, err := readLine(br)
		if tooLong {
			errs = append(errs, &ParseError{Number: n, Err: fmt.Errorf("the line is longer than the %d bytes a log line may carry here, so it is skipped and the lines after it are still read", MaxLineBytes)})
		} else if text := strings.TrimSuffix(strings.TrimSpace(raw), ","); text != "" && text != "[" && text != "]" {
			line, perr := ParseLine(text)
			if perr != nil {
				errs = append(errs, &ParseError{Number: n, Raw: text, Err: perr})
			} else {
				line.Number = n
				lines = append(lines, line)
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				errs = append(errs, err)
			}
			return lines, errs
		}
	}
}

// readLine returns the next line without its newline, however long the lines
// of the log are. One past MaxLineBytes is discarded to its end and reported
// as tooLong, so it costs its own verdict rather than the rest of the log.
func readLine(br *bufio.Reader) (string, bool, error) {
	var (
		b       strings.Builder
		tooLong bool
	)
	for {
		chunk, more, err := br.ReadLine()
		if err != nil {
			return b.String(), tooLong, err
		}
		if tooLong || b.Len()+len(chunk) > MaxLineBytes {
			tooLong = true
			b.Reset()
		} else {
			b.Write(chunk)
		}
		if !more {
			return b.String(), tooLong, nil
		}
	}
}

// ParseLine reads one log line.
func ParseLine(text string) (Line, error) {
	if strings.HasPrefix(text, "{") {
		return parseJSON(text)
	}
	return parseCombined(text)
}

// jsonLine is one request as JSON. The Cloudflare log export names its fields
// clientIP, userAgent, clientRequestPath, edgeResponseStatus and datetime; the
// plainer spellings beside them are what other exporters write.
type jsonLine struct {
	ClientIP          string `json:"clientIP"`
	IP                string `json:"ip"`
	RemoteAddr        string `json:"remote_addr"`
	UserAgent         string `json:"userAgent"`
	UserAgentSnake    string `json:"user_agent"`
	ClientRequestPath string `json:"clientRequestPath"`
	Path              string `json:"path"`
	EdgeStatus        *int   `json:"edgeResponseStatus"`
	Status            *int   `json:"status"`
	Datetime          string `json:"datetime"`
	Time              string `json:"time"`
	Timestamp         string `json:"timestamp"`
}

func parseJSON(text string) (Line, error) {
	var j jsonLine
	if err := json.Unmarshal([]byte(text), &j); err != nil {
		return Line{}, err
	}
	ip, err := parseAddr(first(j.ClientIP, j.IP, j.RemoteAddr))
	if err != nil {
		return Line{}, err
	}
	at, err := parseTime(first(j.Datetime, j.Time, j.Timestamp))
	if err != nil {
		return Line{}, err
	}
	line := Line{
		Time:      at,
		IP:        ip,
		UserAgent: first(j.UserAgent, j.UserAgentSnake),
		Path:      first(j.ClientRequestPath, j.Path),
	}
	switch {
	case j.EdgeStatus != nil:
		line.Status = *j.EdgeStatus
	case j.Status != nil:
		line.Status = *j.Status
	}
	return line, nil
}

func parseCombined(text string) (Line, error) {
	fields, err := clfFields(text)
	if err != nil {
		return Line{}, err
	}
	if len(fields) < 6 {
		return Line{}, fmt.Errorf("a combined log line needs the address, the time, the request and the status, got %d fields", len(fields))
	}
	ip, err := parseAddr(fields[0])
	if err != nil {
		return Line{}, err
	}
	at, err := time.Parse(clfTime, fields[3])
	if err != nil {
		return Line{}, fmt.Errorf("the bracketed time %q: %w", fields[3], err)
	}
	path := fields[4]
	if parts := strings.Fields(path); len(parts) >= 2 {
		path = parts[1]
	}
	var status int
	if fields[5] != "-" {
		if status, err = strconv.Atoi(fields[5]); err != nil {
			return Line{}, fmt.Errorf("the status %q: %w", fields[5], err)
		}
	}
	var userAgent string
	if len(fields) > 8 {
		userAgent = fields[8]
	}
	return Line{Time: at, IP: ip, UserAgent: userAgent, Path: path, Status: status}, nil
}

// clfFields splits a combined log line into its fields, keeping a quoted or
// bracketed field whole and unescaping the backslashes inside it.
func clfFields(text string) ([]string, error) {
	var fields []string
	for i := 0; i < len(text); {
		if text[i] == ' ' {
			i++
			continue
		}
		var closing byte
		switch text[i] {
		case '"':
			closing = '"'
		case '[':
			closing = ']'
		}
		if closing == 0 {
			j := strings.IndexByte(text[i:], ' ')
			if j < 0 {
				fields = append(fields, text[i:])
				break
			}
			fields = append(fields, text[i:i+j])
			i += j
			continue
		}
		var b strings.Builder
		for i++; ; {
			if i >= len(text) {
				return nil, fmt.Errorf("a field is never closed with %q", string(closing))
			}
			if text[i] == '\\' && i+1 < len(text) {
				b.WriteByte(text[i+1])
				i += 2
				continue
			}
			if text[i] == closing {
				i++
				break
			}
			b.WriteByte(text[i])
			i++
		}
		fields = append(fields, b.String())
	}
	return fields, nil
}

func parseAddr(text string) (netip.Addr, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return netip.Addr{}, errors.New("the line carries no client address")
	}
	if addr, err := netip.ParseAddr(text); err == nil {
		return addr.Unmap(), nil
	}
	if ap, err := netip.ParseAddrPort(text); err == nil {
		return ap.Addr().Unmap(), nil
	}
	return netip.Addr{}, fmt.Errorf("%q is not a client address: an audit matches addresses against published ranges, so a name decides nothing", text)
}

func parseTime(text string) (time.Time, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return time.Time{}, errors.New("the line carries no timestamp: which snapshot and which robots.txt were in force cannot be read without one")
	}
	for _, layout := range []string{time.RFC3339Nano, clfTime, "2006-01-02 15:04:05"} {
		if at, err := time.Parse(layout, text); err == nil {
			return at, nil
		}
	}
	return time.Time{}, fmt.Errorf("%q is in no time format read here: RFC 3339, or the bracketed form of Combined Log Format", text)
}

func first(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

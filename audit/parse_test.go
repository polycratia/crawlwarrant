package audit

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const gptbotAgent = `Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.2; +https://openai.com/gptbot`

var requested = time.Date(2026, time.November, 1, 6, 30, 0, 0, time.UTC)

func TestParseCombinedLogFormat(t *testing.T) {
	line, err := ParseLine(`192.0.2.10 - - [01/Nov/2026:06:30:00 +0000] "GET /articles/one?q=a HTTP/1.1" 200 2326 "-" "` + gptbotAgent + `"`)
	if err != nil {
		t.Fatalf("ParseLine: %v", err)
	}
	if !line.Time.Equal(requested) {
		t.Errorf("time = %s, want %s", line.Time, requested)
	}
	if line.IP != netip.MustParseAddr("192.0.2.10") {
		t.Errorf("ip = %s, want 192.0.2.10", line.IP)
	}
	if line.Path != "/articles/one?q=a" {
		t.Errorf("path = %q, want the target of the request line", line.Path)
	}
	if line.Status != 200 || line.UserAgent != gptbotAgent {
		t.Errorf("status = %d, user agent = %q, want 200 and the quoted agent whole", line.Status, line.UserAgent)
	}
}

func TestParseCombinedKeepsAQuoteInsideTheUserAgent(t *testing.T) {
	line, err := ParseLine(`192.0.2.10 - - [01/Nov/2026:06:30:00 +0000] "GET / HTTP/1.1" 404 - "-" "GPTBot/1.2 \"beta\""`)
	if err != nil {
		t.Fatalf("ParseLine: %v", err)
	}
	if line.UserAgent != `GPTBot/1.2 "beta"` {
		t.Errorf("user agent = %q, want the escaped quotes unescaped", line.UserAgent)
	}
	if line.Status != 404 {
		t.Errorf("status = %d, want 404 with the byte count written as -", line.Status)
	}
}

func TestParseCloudflareExport(t *testing.T) {
	line, err := ParseLine(`{"clientIP":"2001:db8::1","userAgent":"` + gptbotAgent + `","clientRequestPath":"/private","edgeResponseStatus":200,"datetime":"2026-11-01T06:30:00Z"}`)
	if err != nil {
		t.Fatalf("ParseLine: %v", err)
	}
	if line.IP != netip.MustParseAddr("2001:db8::1") || !line.Time.Equal(requested) {
		t.Errorf("line = %+v, want the documentation address and the datetime it carried", line)
	}
	if line.Path != "/private" || line.Status != 200 || line.UserAgent != gptbotAgent {
		t.Errorf("line = %+v, want the path, the edge status and the agent", line)
	}
}

func TestReadJSONLinesAndAnArrayOfThem(t *testing.T) {
	object := `{"ip":"192.0.2.10","user_agent":"` + gptbotAgent + `","path":"/","status":200,"time":"2026-11-01T06:30:00Z"}`
	for name, log := range map[string]string{
		"a line per request": object + "\n" + object + "\n",
		"one array":          "[\n" + object + ",\n" + object + "\n]\n",
	} {
		t.Run(name, func(t *testing.T) {
			lines, errs := Read(strings.NewReader(log))
			if len(errs) != 0 {
				t.Fatalf("errors = %v, want none", errs)
			}
			if len(lines) != 2 {
				t.Fatalf("lines = %+v, want both requests", lines)
			}
			if lines[0].Path != "/" || lines[0].Status != 200 {
				t.Errorf("line = %+v, want the plainer field spellings read too", lines[0])
			}
		})
	}
}

func TestReadReportsTheLineItCouldNotRead(t *testing.T) {
	good := `192.0.2.10 - - [01/Nov/2026:06:30:00 +0000] "GET / HTTP/1.1" 200 1 "-" "` + gptbotAgent + `"`
	lines, errs := Read(strings.NewReader(good + "\nnot a log line at all\n" + good + "\n"))
	if len(lines) != 2 {
		t.Errorf("lines = %d, want the two readable ones", len(lines))
	}
	if len(errs) != 1 {
		t.Fatalf("errors = %v, want the one line that could not be read", errs)
	}
	var pe *ParseError
	if !errors.As(errs[0], &pe) {
		t.Fatalf("error = %v, want a *ParseError", errs[0])
	}
	if pe.Number != 2 {
		t.Errorf("number = %d, want the second line", pe.Number)
	}
}

func TestReadKeepsReadingPastAnOversizedLine(t *testing.T) {
	good := `2001:db8::1 - - [01/Nov/2026:06:30:00 +0000] "GET / HTTP/1.1" 200 1 "-" "` + gptbotAgent + `"`
	oversized := strings.Repeat("x", MaxLineBytes+1)
	lines, errs := Read(strings.NewReader(good + "\n" + oversized + "\n" + good + "\n"))
	if len(lines) != 2 {
		t.Errorf("lines = %d, want both readable lines: one oversized line costs its own verdict, not the log", len(lines))
	}
	if len(errs) != 1 {
		t.Fatalf("errors = %v, want the one line that was too long to read", errs)
	}
	var pe *ParseError
	if !errors.As(errs[0], &pe) {
		t.Fatalf("error = %v, want a *ParseError", errs[0])
	}
	if pe.Number != 2 {
		t.Errorf("number = %d, want the second line", pe.Number)
	}
	if len(lines) == 2 && lines[1].Number != 3 {
		t.Errorf("number of the last line = %d, want 3: the skipped line still counts where it was read", lines[1].Number)
	}
}

func TestParseRefusesALineAnAuditCannotPlaceInTime(t *testing.T) {
	cases := map[string]string{
		"no timestamp":          `{"clientIP":"192.0.2.10","userAgent":"GPTBot","clientRequestPath":"/"}`,
		"an unreadable time":    `{"clientIP":"192.0.2.10","datetime":"yesterday","clientRequestPath":"/"}`,
		"a name for an address": `{"clientIP":"crawler.example","datetime":"2026-11-01T06:30:00Z"}`,
	}
	for name, text := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseLine(text); err == nil {
				t.Fatal("no error, want the line refused: a verdict needs the address and the moment it arrived")
			}
		})
	}
}

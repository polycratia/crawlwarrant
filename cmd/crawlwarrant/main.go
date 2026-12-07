// Command crawlwarrant reads a robots.txt file against what crawler operators
// publish about the tokens it names and reports where the file contradicts
// itself, and reads access logs into the four buckets an audit keeps apart.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/polycratia/crawlwarrant/audit"
	"github.com/polycratia/crawlwarrant/identity"
	"github.com/polycratia/crawlwarrant/lint"
	"github.com/polycratia/crawlwarrant/robots"
	"github.com/polycratia/crawlwarrant/webbotauth"
)

// Exit codes. A warning is not a failure: a site may well mean it.
const (
	exitOK      = 0
	exitErrors  = 1
	exitFailure = 2
)

// DefaultTimeout bounds one fetch when -timeout gives none.
const DefaultTimeout = 10 * time.Second

const usage = `usage: crawlwarrant <command> [flags] [arguments]

commands:
  lint   read a robots.txt file against what crawler operators publish
  audit  read access logs into the four buckets an audit keeps apart

crawlwarrant lint [flags] <path or URL>

lint reads a robots.txt file against what crawler operators publish about the
tokens it names. A path is read from disk; an http or https URL is fetched
through the address policy a key directory fetch dials under, following up to
the five redirects RFC 9309 asks for, with every hop checked again.

  -citation        the site wants to be cited in AI answers, which makes a
                   disallowed search-index crawler an error, not a warning
  -json            print the findings as JSON
  -path string     path the rules are read for (default "/")
  -timeout value   bound on one fetch (default 10s)

exit codes: 0 nothing worse than a warning, 1 at least one error, 2 the file
could not be read.

crawlwarrant audit [flags] <log path>...

audit reads Combined Log Format, the Cloudflare log export JSON and JSON lines,
and puts every line naming a published token into one of four buckets that are
never summed. A path of "-" reads the log from standard input.

  -dns             make the reverse lookups at audit time, labelled as made
                   then, for the tokens whose operators publish suffixes
  -json            print the report as JSON
  -now value       RFC 3339 moment the audit is made (default now)
  -robots value    dated robots.txt, as <date>=<path> or a path named like
                   robots.2026-11-01.txt, given once per version
  -snapshots value JSON file of recorded range fetches, given once per file

exit codes: 0 the audit ran, 1 some lines could not be read, 2 the logs or the
material they are read against could not be read.
`

var (
	errScheme    = errors.New("a robots.txt is fetched over http or https only")
	errRedirects = fmt.Errorf("a robots.txt fetch follows the %d redirects RFC 9309 asks for and no more", robots.MaxRedirects)
)

func main() {
	c := command{out: os.Stdout, in: os.Stdin}
	code, err := c.run(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "crawlwarrant: %v\n", err)
	}
	os.Exit(code)
}

// command is one run of the tool: where output goes, where a path of "-" reads
// from, and, for a URL, the address policy and the resolvers a fetch or an
// audit works through. The tests set their own of each, so none of them
// reaches a network a published policy would refuse, or live DNS.
type command struct {
	out      io.Writer
	in       io.Reader
	policy   func(netip.Addr) error
	resolver webbotauth.Resolver
	names    identity.Resolver
}

// pathList collects a flag given once per file.
type pathList []string

func (p *pathList) String() string { return strings.Join(*p, ", ") }

func (p *pathList) Set(value string) error {
	if value == "" {
		return errors.New("needs a value")
	}
	*p = append(*p, value)
	return nil
}

// report is what lint -json prints.
type report struct {
	Source   string         `json:"source"`
	Path     string         `json:"path"`
	Errors   int            `json:"errors"`
	Warnings int            `json:"warnings"`
	Summary  string         `json:"summary"`
	Findings []lint.Finding `json:"findings"`
}

// auditReport is what audit -json prints: the counts as the audit keeps them,
// four tallies and no total, with every result and the lines that were unread.
type auditReport struct {
	Sources []string         `json:"sources"`
	Now     time.Time        `json:"now"`
	Counts  audit.Counts     `json:"counts"`
	Tokens  []audit.TokenRow `json:"tokens"`
	Results []audit.Result   `json:"results"`
	Unnamed int              `json:"unnamed"`
	Unread  []string         `json:"unread,omitempty"`
}

func (c command) run(args []string) (int, error) {
	if len(args) == 0 {
		return exitFailure, fmt.Errorf("a command is needed\n\n%s", usage)
	}
	switch args[0] {
	case "lint":
		return c.lint(args[1:])
	case "audit":
		return c.audit(args[1:])
	case "help", "-h", "-help", "--help":
		fmt.Fprint(c.out, usage)
		return exitOK, nil
	}
	return exitFailure, fmt.Errorf("unknown command %q\n\n%s", args[0], usage)
}

func (c command) lint(args []string) (int, error) {
	fs := flag.NewFlagSet("lint", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	var (
		asJSON   = fs.Bool("json", false, "print the findings as JSON")
		path     = fs.String("path", lint.DefaultPath, "path the rules are read for")
		citation = fs.Bool("citation", false, "the site wants to be cited in AI answers")
		timeout  = fs.Duration("timeout", DefaultTimeout, "bound on one fetch")
	)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(c.out, usage)
			return exitOK, nil
		}
		return exitFailure, fmt.Errorf("%v\n\n%s", err, usage)
	}
	if fs.NArg() != 1 {
		return exitFailure, fmt.Errorf("lint reads one robots.txt file or URL\n\n%s", usage)
	}

	source := fs.Arg(0)
	opts := lint.Options{Path: *path, WantCitation: *citation}
	if opts.Path == "" {
		opts.Path = lint.DefaultPath
	}
	file, err := c.read(context.Background(), source, *timeout)
	if err != nil {
		return exitFailure, err
	}
	findings := lint.Check(file, opts)
	if err := c.print(source, opts, findings, *asJSON); err != nil {
		return exitFailure, err
	}
	if errs, _ := lint.Count(findings); errs > 0 {
		return exitErrors, nil
	}
	return exitOK, nil
}

func (c command) print(source string, opts lint.Options, findings []lint.Finding, asJSON bool) error {
	if !asJSON {
		_, err := io.WriteString(c.out, lint.Text(findings))
		return err
	}
	errs, warnings := lint.Count(findings)
	summary := lint.Summary(findings)
	if findings == nil {
		findings = []lint.Finding{}
	}
	enc := json.NewEncoder(c.out)
	enc.SetIndent("", "  ")
	return enc.Encode(report{
		Source:   source,
		Path:     opts.Path,
		Errors:   errs,
		Warnings: warnings,
		Summary:  summary,
		Findings: findings,
	})
}

func (c command) audit(args []string) (int, error) {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	var snapshots, versions pathList
	fs.Var(&snapshots, "snapshots", "JSON file of recorded range fetches")
	fs.Var(&versions, "robots", "dated robots.txt, as <date>=<path> or a path carrying the date")
	var (
		asJSON = fs.Bool("json", false, "print the report as JSON")
		at     = fs.String("now", "", "RFC 3339 moment the audit is made")
		useDNS = fs.Bool("dns", false, "make the reverse lookups at audit time")
	)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(c.out, usage)
			return exitOK, nil
		}
		return exitFailure, fmt.Errorf("%v\n\n%s", err, usage)
	}
	if fs.NArg() == 0 {
		return exitFailure, fmt.Errorf("audit reads one or more log files, or \"-\" for standard input\n\n%s", usage)
	}

	now := time.Now()
	if *at != "" {
		parsed, err := time.Parse(time.RFC3339, *at)
		if err != nil {
			return exitFailure, fmt.Errorf("-now %q: %w", *at, err)
		}
		now = parsed
	}
	opts := audit.Options{Now: now}
	for _, path := range snapshots {
		loaded, err := readSnapshots(path)
		if err != nil {
			return exitFailure, err
		}
		opts.Snapshots = append(opts.Snapshots, loaded...)
	}
	for _, spec := range versions {
		version, err := readVersion(spec)
		if err != nil {
			return exitFailure, err
		}
		opts.Robots = append(opts.Robots, version)
	}
	if *useDNS {
		opts.Resolver = c.names
		if opts.Resolver == nil {
			opts.Resolver = net.DefaultResolver
		}
	}

	var (
		lines  []audit.Line
		unread []string
	)
	for _, path := range fs.Args() {
		got, errs, err := c.readLog(path)
		if err != nil {
			return exitFailure, err
		}
		lines = append(lines, got...)
		for _, err := range errs {
			unread = append(unread, fmt.Sprintf("%s: %v", path, err))
		}
	}

	rep := audit.Run(context.Background(), lines, opts)
	if err := c.printAudit(fs.Args(), now, rep, unread, *asJSON); err != nil {
		return exitFailure, err
	}
	if len(unread) > 0 {
		return exitErrors, nil
	}
	return exitOK, nil
}

func (c command) printAudit(sources []string, now time.Time, rep audit.Report, unread []string, asJSON bool) error {
	if asJSON {
		enc := json.NewEncoder(c.out)
		enc.SetIndent("", "  ")
		return enc.Encode(auditReport{
			Sources: sources,
			Now:     now,
			Counts:  rep.Counts,
			Tokens:  rep.Tokens,
			Results: rep.Results,
			Unnamed: rep.Unnamed,
			Unread:  unread,
		})
	}
	if _, err := io.WriteString(c.out, audit.Text(rep)); err != nil {
		return err
	}
	if len(unread) == 0 {
		return nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\n%d lines could not be read:\n", len(unread))
	for _, u := range unread {
		fmt.Fprintf(&b, "  %s\n", u)
	}
	_, err := io.WriteString(c.out, b.String())
	return err
}

// readLog reads one log, or standard input for a path of "-". A line it cannot
// read travels back beside the ones it could: the audit runs on what is there.
func (c command) readLog(path string) ([]audit.Line, []error, error) {
	r := c.in
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return nil, nil, err
		}
		defer f.Close()
		r = f
	}
	if r == nil {
		return nil, nil, errors.New("no standard input to read the log from")
	}
	lines, errs := audit.Read(r)
	return lines, errs, nil
}

func readSnapshots(path string) ([]identity.Snapshot, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	snaps, err := audit.ParseSnapshots(f)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	return snaps, nil
}

func readVersion(spec string) (audit.Version, error) {
	from, path, err := audit.Dated(spec)
	if err != nil {
		return audit.Version{}, err
	}
	f, err := os.Open(path)
	if err != nil {
		return audit.Version{}, err
	}
	defer f.Close()
	file, err := robots.Parse(f)
	if err != nil {
		return audit.Version{}, fmt.Errorf("reading %s: %w", path, err)
	}
	return audit.Version{From: from, Source: path, File: file}, nil
}

// read returns the parsed file the argument names: a path on disk, or an http
// or https URL fetched under the address policy.
func (c command) read(ctx context.Context, source string, timeout time.Duration) (robots.File, error) {
	if u, err := url.Parse(source); err == nil && u.Scheme != "" {
		return c.fetch(ctx, source, timeout)
	}
	f, err := os.Open(source)
	if err != nil {
		return robots.File{}, err
	}
	defer f.Close()
	file, err := robots.Parse(f)
	if err != nil {
		return robots.File{}, fmt.Errorf("reading %s: %w", source, err)
	}
	return file, nil
}

func (c command) fetch(ctx context.Context, target string, timeout time.Duration) (robots.File, error) {
	if err := allowedScheme(target); err != nil {
		return robots.File{}, err
	}
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	dialer := &webbotauth.Dialer{Resolver: c.resolver, Policy: c.policy}
	redirects := 0
	client := &http.Client{
		Transport: &http.Transport{DialContext: dialer.DialContext},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			redirects = len(via)
			if redirects > robots.MaxRedirects {
				return fmt.Errorf("%s is redirect %d: %w", req.URL, redirects, errRedirects)
			}
			return allowedScheme(req.URL.String())
		},
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return robots.File{}, fmt.Errorf("%s: %w", target, err)
	}
	req.Header.Set("Accept", "text/plain")

	resp, err := client.Do(req)
	if err != nil {
		return robots.File{}, fmt.Errorf("fetching %s: %w", target, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, robots.MaxBytes+1))
	if err != nil {
		return robots.File{}, fmt.Errorf("reading %s: %w", target, err)
	}
	p := robots.FromFetch(robots.Outcome{Status: resp.StatusCode, Redirects: redirects, Body: body})
	if p.Effect != robots.EffectRules {
		return robots.File{}, fmt.Errorf("%s: %s", target, p.Reason)
	}
	return p.File, nil
}

// allowedScheme refuses a URL this command does not fetch. Every redirect hop
// goes through it again, because a hop is where a fetch is aimed somewhere
// else.
func allowedScheme(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%q: %v: %w", raw, err, errScheme)
	}
	switch u.Scheme {
	case "http", "https":
		return nil
	}
	return fmt.Errorf("%q names the scheme %q: %w", raw, u.Scheme, errScheme)
}

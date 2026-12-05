package audit

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/polycratia/crawlwarrant/identity"
	"github.com/polycratia/crawlwarrant/purpose"
	"github.com/polycratia/crawlwarrant/robots"
)

// Bucket is where one log line lands. The four verdicts are kept apart on
// purpose: a fetch the site allowed, a fetch it refused, a fetch whose vendor
// publishes that robots.txt may not apply to it, and a request that only named
// a vendor token answer different questions, and a sum of them answers none.
type Bucket uint8

const (
	// BucketUnsettled is the zero Bucket: the records a verdict needs are not
	// there, so the line gets the reason instead of one.
	BucketUnsettled Bucket = iota
	// BucketCompliant is a verified fetch of a path the robots.txt in force at
	// the time allowed.
	BucketCompliant
	// BucketViolating is a verified fetch of a path that robots.txt refused.
	BucketViolating
	// BucketUserInitiated is a verified fetch whose vendor does not publish that
	// robots.txt binds the token: neither compliance nor violation.
	BucketUserInitiated
	// BucketClaimant is a request that named a vendor token from outside the
	// ranges that vendor published for it.
	BucketClaimant
)

func (b Bucket) String() string {
	switch b {
	case BucketCompliant:
		return "verified-compliant"
	case BucketViolating:
		return "verified-violating"
	case BucketUserInitiated:
		return "verified-user-initiated"
	case BucketClaimant:
		return "claimant"
	}
	return "unsettled"
}

func (b Bucket) MarshalJSON() ([]byte, error) {
	return []byte(strconv.Quote(b.String())), nil
}

// Kinds of Reason this package adds to the chain an Evidence already carries.
const (
	// ReasonSnapshotAfterRequest reports a line older than every snapshot of the
	// ranges for its token: what those ranges held then was never recorded.
	ReasonSnapshotAfterRequest = "snapshot-after-request"
	// ReasonSnapshotMissing reports a token no snapshot was supplied for.
	ReasonSnapshotMissing = "snapshot-missing"
	// ReasonRobotsAfterRequest reports a line older than every dated robots.txt.
	ReasonRobotsAfterRequest = "robots-after-request"
	// ReasonRobotsMissing reports that no robots.txt version was supplied.
	ReasonRobotsMissing = "robots-missing"
	// ReasonFCrDNSAtAuditTime labels a reverse lookup made while auditing, long
	// after the request it is read against.
	ReasonFCrDNSAtAuditTime = "fcrdns-at-audit-time"
	// ReasonClaimant reports a vendor token named from outside the ranges.
	ReasonClaimant = "claimant"
	// ReasonNeverFetches reports a token the operator sends no request under.
	ReasonNeverFetches = "token-never-fetches"
	// ReasonRobotsMayNotApply reports a verified token its vendor does not
	// publish as bound by robots.txt.
	ReasonRobotsMayNotApply = "robots-may-not-apply"
	// ReasonAllowed reports the path as the robots.txt in force allowed it.
	ReasonAllowed = "allowed-by-robots"
	// ReasonRefused reports the path as that robots.txt refused it.
	ReasonRefused = "refused-by-robots"
	// ReasonPurposeStale reports a purpose row whose source was read long ago.
	ReasonPurposeStale = "purpose-row-stale"
)

// Reason is one step of the chain that put a line in its bucket.
type Reason struct {
	Kind    string `json:"kind"`
	Message string `json:"message"`
}

// Version is one robots.txt and the moment it took effect, as a dated file
// supplies it. Compliance is judged against the version in force when the
// request arrived, never against the file as it reads today.
type Version struct {
	From   time.Time
	Source string
	File   robots.File
}

// Options is what the lines are read against.
type Options struct {
	// Snapshots are recorded fetches of the range files operators publish. The
	// one effective at a line's own timestamp decides that line.
	Snapshots []identity.Snapshot
	// Robots are the dated robots.txt versions, in any order.
	Robots []Version
	// Resolver, when set, is asked about an address no snapshot verified. The
	// answer is labelled as a lookup made at audit time.
	Resolver identity.Resolver
	// Now is the moment the audit is made, used for the age of a purpose row and
	// for labelling a reverse lookup. Zero means time.Now.
	Now time.Time
}

// Counts holds the tallies a report keeps apart. There is deliberately no
// total: adding a fetch the site allowed to one it refused, or to a request
// that only claimed the name, answers no question anyone asked.
type Counts struct {
	Compliant     int `json:"verifiedCompliant"`
	Violating     int `json:"verifiedViolating"`
	UserInitiated int `json:"verifiedUserInitiated"`
	Claimant      int `json:"claimant"`
	Unsettled     int `json:"unsettled"`
}

// Of returns the count of one bucket.
func (c Counts) Of(b Bucket) int {
	switch b {
	case BucketCompliant:
		return c.Compliant
	case BucketViolating:
		return c.Violating
	case BucketUserInitiated:
		return c.UserInitiated
	case BucketClaimant:
		return c.Claimant
	}
	return c.Unsettled
}

func (c *Counts) add(b Bucket) {
	switch b {
	case BucketCompliant:
		c.Compliant++
	case BucketViolating:
		c.Violating++
	case BucketUserInitiated:
		c.UserInitiated++
	case BucketClaimant:
		c.Claimant++
	default:
		c.Unsettled++
	}
}

// Result is where one log line landed and the chain that put it there.
type Result struct {
	Line       Line      `json:"line"`
	Token      string    `json:"token"`
	Operator   string    `json:"operator"`
	Bucket     Bucket    `json:"bucket"`
	Verified   bool      `json:"verified"`
	Evidence   string    `json:"evidence"`
	Snapshot   string    `json:"snapshot,omitempty"`
	Robots     string    `json:"robots,omitempty"`
	RobotsFrom time.Time `json:"robotsFrom,omitempty"`
	Rule       string    `json:"rule,omitempty"`
	RuleLine   int       `json:"ruleLine,omitempty"`
	Reasons    []Reason  `json:"reasons"`
}

// TokenRow is one product token the log named, with its own counts.
type TokenRow struct {
	Token    string `json:"token"`
	Operator string `json:"operator"`
	Counts   Counts `json:"counts"`
}

// Report is what an audit found.
type Report struct {
	Counts  Counts     `json:"counts"`
	Tokens  []TokenRow `json:"tokens"`
	Results []Result   `json:"results"`
	// Unnamed counts the lines naming no published token. They are no bucket's
	// business: nothing was claimed, so nothing is weighed.
	Unnamed int `json:"unnamed"`
}

// Run reads every line into its bucket and counts them per token. A line that
// names no published token is counted as unnamed and placed nowhere.
func Run(ctx context.Context, lines []Line, opts Options) Report {
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	rep := Report{Tokens: []TokenRow{}, Results: []Result{}}
	index := make(map[string]int)
	for _, line := range lines {
		res, ok := classify(ctx, line, opts, now)
		if !ok {
			rep.Unnamed++
			continue
		}
		rep.Counts.add(res.Bucket)
		i, seen := index[res.Token]
		if !seen {
			rep.Tokens = append(rep.Tokens, TokenRow{Token: res.Token, Operator: res.Operator})
			i = len(rep.Tokens) - 1
			index[res.Token] = i
		}
		rep.Tokens[i].Counts.add(res.Bucket)
		rep.Results = append(rep.Results, res)
	}
	slices.SortStableFunc(rep.Tokens, func(a, b TokenRow) int {
		return cmp.Or(cmp.Compare(a.Operator, b.Operator), cmp.Compare(a.Token, b.Token))
	})
	return rep
}

func classify(ctx context.Context, line Line, opts Options, now time.Time) (Result, bool) {
	token, ok := identity.Claim(line.UserAgent)
	if !ok {
		return Result{}, false
	}
	look, _ := purpose.Lookup(token, now)
	row := look.Row
	res := Result{Line: line, Token: token, Operator: row.Operator, Evidence: identity.EvidenceAnonymous.String()}
	res.Reasons = append(res.Reasons, pick(look.Reasons, purpose.ReasonStale, ReasonPurposeStale)...)

	if !row.Fetches {
		res.Bucket, res.Evidence = BucketClaimant, identity.EvidenceClaimant.String()
		res.Reasons = append(res.Reasons, pick(look.Reasons, purpose.ReasonNeverFetches, ReasonNeverFetches)...)
		res.Reasons = append(res.Reasons, Reason{ReasonClaimant, fmt.Sprintf("%s sends no request under %s, so %s named a token nobody fetches with", row.Operator, token, line.IP)})
		return res, true
	}

	var ev identity.Evidence
	snap, found := effectiveSnapshot(opts.Snapshots, token, line.Time)
	switch {
	case found:
		res.Snapshot = source(snap)
		ev = snap.Verify(line.IP, token, line.Time)
		res.Reasons = append(res.Reasons, fromIdentity(ev.Reasons)...)
	case anySnapshot(opts.Snapshots, token):
		res.Reasons = append(res.Reasons, Reason{ReasonSnapshotAfterRequest, fmt.Sprintf("every snapshot of the ranges published for %s was fetched after %s, when this request arrived: what they held then is not recorded, so this line gets no verdict", token, stamp(line.Time))})
	default:
		res.Reasons = append(res.Reasons, Reason{ReasonSnapshotMissing, fmt.Sprintf("no snapshot of %s was supplied for %s: an address decides nothing without the ranges published at the time", row.RangeFileURL, token)})
	}

	if !ev.Kind.Verifies() && opts.Resolver != nil && len(row.ReverseDNS) > 0 {
		dns := identity.FCrDNS(ctx, opts.Resolver, line.IP, token, row.ReverseDNS)
		res.Reasons = append(res.Reasons, fromIdentity(dns.Reasons)...)
		res.Reasons = append(res.Reasons, Reason{ReasonFCrDNSAtAuditTime, fmt.Sprintf("that lookup was made at audit time, %s, not when the request arrived at %s: a name can be assigned, withdrawn or reassigned in between", stamp(now), stamp(line.Time))})
		if dns.Kind.Verifies() {
			ev = dns
		}
	}

	if !ev.Kind.Verifies() {
		if found && hasReason(res.Reasons, identity.ReasonOutOfRange) {
			res.Bucket, res.Evidence = BucketClaimant, identity.EvidenceClaimant.String()
			res.Reasons = append(res.Reasons, Reason{ReasonClaimant, fmt.Sprintf("the request named %s from %s, outside the ranges %s published for it when it arrived: a claimant, and nothing of it is weighed against %s", token, line.IP, row.Operator, row.Operator)})
		}
		return res, true
	}
	res.Verified, res.Evidence = true, ev.Kind.String()
	if ev.Detail != "" {
		res.Snapshot = ev.Detail
	}

	if row.RobotsApplies != purpose.RobotsYes {
		res.Bucket = BucketUserInitiated
		res.Reasons = append(res.Reasons, pick(look.Reasons, purpose.ReasonRobotsMayNot, ReasonRobotsMayNotApply)...)
		res.Reasons = append(res.Reasons, pick(look.Reasons, purpose.ReasonRobotsUnknown, ReasonRobotsMayNotApply)...)
		res.Reasons = append(res.Reasons, Reason{ReasonRobotsMayNotApply, fmt.Sprintf("%s is verified, and %s does not publish that robots.txt binds it: %s is neither compliance nor violation", token, row.Operator, line.Path)})
		return res, true
	}

	version, ok := effectiveVersion(opts.Robots, line.Time)
	if !ok {
		if len(opts.Robots) == 0 {
			res.Reasons = append(res.Reasons, Reason{ReasonRobotsMissing, fmt.Sprintf("no robots.txt version was supplied: what the site allowed %s at %s cannot be read", token, stamp(line.Time))})
			return res, true
		}
		res.Reasons = append(res.Reasons, Reason{ReasonRobotsAfterRequest, fmt.Sprintf("every robots.txt version supplied took effect after %s, when this request arrived: the file in force then is not here, so this line gets no verdict", stamp(line.Time))})
		return res, true
	}
	res.Robots, res.RobotsFrom = version.Source, version.From
	group, named := version.File.Select(token)
	rule, matched := group.Match(line.Path)
	switch {
	case !named:
		res.Bucket = BucketCompliant
		res.Reasons = append(res.Reasons, Reason{ReasonAllowed, fmt.Sprintf("the robots.txt in force from %s names no group for %s and no * group: %s was allowed", day(version.From), token, line.Path)})
	case !matched:
		res.Bucket = BucketCompliant
		res.Reasons = append(res.Reasons, Reason{ReasonAllowed, fmt.Sprintf("no rule of the %q group of the robots.txt in force from %s matches %s: it was allowed", group.Token, day(version.From), line.Path)})
	case rule.Kind == robots.Disallow:
		res.Bucket = BucketViolating
		res.Rule, res.RuleLine = ruleText(rule), rule.Line
		res.Reasons = append(res.Reasons, Reason{ReasonRefused, fmt.Sprintf("disallow %q on line %d of the robots.txt in force from %s refused %s, and %s fetched it", rule.Pattern, rule.Line, day(version.From), line.Path, token)})
	default:
		res.Bucket = BucketCompliant
		res.Rule, res.RuleLine = ruleText(rule), rule.Line
		res.Reasons = append(res.Reasons, Reason{ReasonAllowed, fmt.Sprintf("allow %q on line %d of the robots.txt in force from %s allowed %s", rule.Pattern, rule.Line, day(version.From), line.Path)})
	}
	return res, true
}

// effectiveSnapshot returns the latest snapshot for the token that was already
// fetched when the request arrived. One taken later speaks for ranges the
// request never met.
func effectiveSnapshot(snapshots []identity.Snapshot, token string, at time.Time) (identity.Snapshot, bool) {
	var best identity.Snapshot
	found := false
	for _, s := range snapshots {
		if !names(s, token) || s.FetchedAt.After(at) {
			continue
		}
		if !found || s.FetchedAt.After(best.FetchedAt) {
			best, found = s, true
		}
	}
	return best, found
}

func anySnapshot(snapshots []identity.Snapshot, token string) bool {
	for _, s := range snapshots {
		if names(s, token) {
			return true
		}
	}
	return false
}

func names(s identity.Snapshot, token string) bool {
	for _, t := range s.Tokens {
		if strings.EqualFold(t, token) {
			return true
		}
	}
	return false
}

func effectiveVersion(versions []Version, at time.Time) (Version, bool) {
	var best Version
	found := false
	for _, v := range versions {
		if v.From.After(at) {
			continue
		}
		if !found || v.From.After(best.From) {
			best, found = v, true
		}
	}
	return best, found
}

func source(s identity.Snapshot) string {
	if s.FinalURL != "" {
		return s.FinalURL
	}
	return s.URL
}

func ruleText(r robots.Rule) string { return fmt.Sprintf("%s %s", r.Kind, r.Pattern) }

func fromIdentity(reasons []identity.Reason) []Reason {
	out := make([]Reason, 0, len(reasons))
	for _, r := range reasons {
		out = append(out, Reason{Kind: r.Kind, Message: r.Message})
	}
	return out
}

// pick returns the purpose reasons of one kind, under the name this package
// gives that step of a chain.
func pick(reasons []purpose.Reason, kind, as string) []Reason {
	var out []Reason
	for _, r := range reasons {
		if r.Kind == kind {
			out = append(out, Reason{Kind: as, Message: r.Message})
		}
	}
	return out
}

func hasReason(reasons []Reason, kind string) bool {
	for _, r := range reasons {
		if r.Kind == kind {
			return true
		}
	}
	return false
}

func stamp(at time.Time) string { return at.UTC().Format(time.RFC3339) }

func day(at time.Time) string { return at.UTC().Format("2006-01-02") }

// Text renders a report for a terminal: the four counts, each on its own line,
// then a row per token. No line of it adds the buckets together.
func Text(rep Report) string {
	var b strings.Builder
	w := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	fmt.Fprintf(w, "verified compliant\t%d\n", rep.Counts.Compliant)
	fmt.Fprintf(w, "verified violating\t%d\n", rep.Counts.Violating)
	fmt.Fprintf(w, "verified user-initiated\t%d\n", rep.Counts.UserInitiated)
	fmt.Fprintf(w, "claimant\t%d\n", rep.Counts.Claimant)
	if rep.Counts.Unsettled > 0 {
		fmt.Fprintf(w, "no verdict\t%d\n", rep.Counts.Unsettled)
	}
	if rep.Unnamed > 0 {
		fmt.Fprintf(w, "named no published token\t%d\n", rep.Unnamed)
	}
	w.Flush()
	b.WriteString("these counts are kept apart: nothing here adds them up\n")
	if len(rep.Tokens) == 0 {
		return b.String()
	}
	b.WriteString("\n")
	w = tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	fmt.Fprint(w, "token\toperator\tcompliant\tviolating\tuser-initiated\tclaimant\tno verdict\n")
	for _, t := range rep.Tokens {
		fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%d\t%d\t%d\n", t.Token, t.Operator,
			t.Counts.Compliant, t.Counts.Violating, t.Counts.UserInitiated, t.Counts.Claimant, t.Counts.Unsettled)
	}
	w.Flush()
	return b.String()
}

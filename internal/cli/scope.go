package cli

import (
	"fmt"
	"io"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/flawtrail/flawtrail-go"
	"github.com/flawtrail/flawtrail-go/internal/web"
)

// place is one address of the scope, or one that somebody asks about.
type place struct {
	target
	// name is a host with a * in it, as a pattern.
	name *regexp.Regexp
	// port is empty when nobody said one. A link that isn't for the web has its scheme there.
	port, path string
	// web is a link to the usual port of http or https.
	web bool
}

var (
	portOf   = regexp.MustCompile(`^(?:\[[^\]]+\]|[^:]*):(\d{1,5})$`)
	starName = regexp.MustCompile(`^[a-z0-9._*-]*\*[a-z0-9._*-]*$`)
)

// placeOf reads an address: a host, a network, or a link with its port and path. Not ok is
// something else, such as the name of an app.
func placeOf(text string) (place, bool) {
	s := strings.TrimSpace(text)
	if s == "" || strings.ContainsAny(s, " \t\n") {
		return place{}, false
	}
	t, ok := readTarget(s)
	out := place{target: t}
	link := scheme.FindString(strings.ToLower(s))
	rest := userinfo.ReplaceAllString(s[len(link):], "")
	if _, isNetwork := network(strings.ToLower(rest)); !isNetwork || link != "" {
		if i := strings.IndexAny(rest, "/?#"); i >= 0 {
			rest, out.path = rest[:i], rest[i:]
		}
	}
	if m := portOf.FindStringSubmatch(rest); m != nil {
		out.port = m[1]
	}
	switch {
	case link == "http://" || link == "https://":
		if out.web = out.port == "" || out.port == "80" || out.port == "443"; out.web {
			out.port = ""
		}
	case link != "" && out.port == "":
		out.port = strings.TrimSuffix(link, "://")
	}
	if i := strings.IndexAny(out.path, "?#"); i >= 0 {
		out.path = out.path[:i]
	}
	if p, err := url.PathUnescape(out.path); err == nil {
		out.path = p
	}
	// /billing, /billing/ and /billing/* are the same place, and /x/../billing too.
	out.path = strings.TrimSuffix(path.Clean("/"+strings.TrimRight(out.path, "*")), "/")
	if host := strings.TrimSuffix(strings.ToLower(portEnd.ReplaceAllString(rest, "")), "."); starName.MatchString(host) {
		out.host, ok = host, true
		out.name = regexp.MustCompile(`^` + strings.ReplaceAll(regexp.QuoteMeta(host), `\*`, `.*`) + `$`)
	}
	return out, ok
}

// sameMachine is whether all that o names is on what p names.
func (p place) sameMachine(o place) bool {
	switch {
	case p.name != nil:
		return o.host != "" && p.name.MatchString(o.host)
	case p.host != "" || o.host != "":
		return p.host == o.host
	}
	return p.from.Is4() == o.from.Is4() && !o.from.Less(p.from) && !p.to.Less(o.to)
}

func (p place) samePath(o place) bool {
	return o.path == p.path || strings.HasPrefix(o.path, p.path+"/")
}

// covers is whether o is in scope when p is: all of it, and on that port.
func (p place) covers(o place) bool {
	port := p.port == o.port
	if p.port == "" {
		port = !p.web || o.port == "" || o.port == "80" || o.port == "443"
	}
	return p.sameMachine(o) && p.samePath(o) && port
}

// forbids is whether o is out of scope when p is. A machine without a port is all of it.
func (p place) forbids(o place) bool {
	return p.sameMachine(o) && p.samePath(o) && (p.port == "" || p.port == o.port)
}

// touches is whether they have anything in common.
func (p place) touches(o place) bool {
	machine := p.sameMachine(o) || o.sameMachine(p) || (p.host == "" && o.host == "" && p.target.fits(o.target))
	return machine && (p.samePath(o) || o.samePath(p)) && (p.port == "" || o.port == "" || p.port == o.port)
}

// near is whether somebody could think that one is the other: another port or path of the same
// machine, or a host below the other.
func (p place) near(o place) bool {
	if p.sameMachine(o) || o.sameMachine(p) || p.touches(o) {
		return true
	}
	a, b := strings.TrimPrefix(p.host, "*."), strings.TrimPrefix(o.host, "*.")
	return a != "" && b != "" && (a == b || strings.HasSuffix(b, "."+a))
}

// The answers about an address.
const (
	inScope    = "in"
	outOfScope = "out"
	unlisted   = "unlisted"
)

type scopeAnswer struct {
	Address string `json:"address"`
	// Answer is in, out or unlisted: on neither list.
	Answer string `json:"answer"`
	// Because are the targets that say so. For out, they are the ones out of scope.
	Because []flawtrail.ScopeItem `json:"because"`
	// Except are out of scope and part of it.
	Except []flawtrail.ScopeItem `json:"except"`
	// Near are in scope and look like it, but aren't the same. For out, they are those that are
	// in scope by name although the target in Because has all of them.
	Near []flawtrail.ScopeItem `json:"near"`
}

// scopeText is the scope of an engagement, with everything that counts in two lists.
type scopeText struct {
	EngagementID string `json:"engagementId"`
	Code         string `json:"code"`
	Status       string `json:"status"`
	TestPeriod   struct {
		Start *time.Time `json:"start"`
		End   *time.Time `json:"end"`
	} `json:"testPeriod"`
	// Summary is what is tested and why.
	Summary string                `json:"summary"`
	Rules   string                `json:"rules"`
	In      []flawtrail.ScopeItem `json:"in"`
	Out     []flawtrail.ScopeItem `json:"out"`
	// Systems and FindingFields are what --system and --field take.
	Systems       []flawtrail.System       `json:"systems"`
	FindingFields []flawtrail.FindingField `json:"findingFields"`
}

func scopeOf(e *flawtrail.EngagementDetails) scopeText {
	s := scopeText{EngagementID: e.ID, Code: e.Code, Status: e.Status, Summary: e.Summary, Rules: e.Rules, In: []flawtrail.ScopeItem{}, Out: []flawtrail.ScopeItem{},
		Systems: append([]flawtrail.System{}, e.Systems...), FindingFields: append([]flawtrail.FindingField{}, e.FindingFields...)}
	s.TestPeriod.Start, s.TestPeriod.End = e.TestPeriod.Start, e.TestPeriod.End
	s.In, s.Out = append(s.In, e.Scope.In...), append(s.Out, e.Scope.Out...)
	for _, v := range e.Scope.AlsoIn {
		s.In = append(s.In, flawtrail.ScopeItem{Value: v})
	}
	for _, v := range e.Scope.AlsoOut {
		s.Out = append(s.Out, flawtrail.ScopeItem{Value: v})
	}
	return s
}

// about says what the two lists have about an address. In scope takes a target that has all of it.
// It never looks a name up, because the scope is about names as somebody wrote them.
func (s scopeText) about(address string) scopeAnswer {
	out := scopeAnswer{Address: address, Answer: unlisted, Because: []flawtrail.ScopeItem{}, Except: []flawtrail.ScopeItem{}, Near: []flawtrail.ScopeItem{}}
	asked, isPlace := placeOf(address)
	same := func(item flawtrail.ScopeItem) bool {
		return strings.EqualFold(strings.TrimSpace(item.Value), strings.TrimSpace(address))
	}
	var in, never []flawtrail.ScopeItem
	for _, item := range s.Out {
		p, ok := placeOf(item.Value)
		ok = ok && isPlace
		switch {
		case same(item), ok && p.forbids(asked):
			never = append(never, item)
		case ok && p.touches(asked):
			out.Except = append(out.Except, item)
		}
	}
	for _, item := range s.In {
		p, ok := placeOf(item.Value)
		ok = ok && isPlace
		switch {
		case same(item), ok && p.covers(asked):
			in = append(in, item)
		case ok && p.near(asked):
			out.Near = append(out.Near, item)
		}
	}
	switch {
	case len(never) > 0:
		out.Answer, out.Because, out.Near = outOfScope, never, []flawtrail.ScopeItem{}
		for _, item := range in {
			if p, ok := placeOf(item.Value); ok && slices.ContainsFunc(never, func(n flawtrail.ScopeItem) bool {
				all, ok := placeOf(n.Value)
				return ok && all.forbids(p)
			}) {
				out.Near = append(out.Near, item)
			}
		}
	case len(in) > 0:
		out.Answer, out.Because, out.Near = inScope, in, []flawtrail.ScopeItem{}
	}
	return out
}

// notCompared are the targets that aren't an address, so that no address can be held against them.
func (s scopeText) notCompared() []flawtrail.ScopeItem {
	out := []flawtrail.ScopeItem{}
	for _, item := range s.Out {
		if _, ok := placeOf(item.Value); !ok {
			out = append(out, item)
		}
	}
	return out
}

// periodNow says when a test period is over or hasn't begun. The last day is part of it.
func periodNow(start, end *time.Time, now time.Time) string {
	switch {
	case start != nil && now.Before(*start):
		return "The test period hasn't started."
	case end != nil && !now.Before(end.AddDate(0, 0, 1)):
		return "The test period is over."
	}
	return ""
}

func itemLine(i flawtrail.ScopeItem) string {
	if i.Notes != "" {
		return i.Value + " (" + i.Notes + ")"
	}
	return i.Value
}

func (a *app) scopeCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "scope [addresses…]",
		Short: "What you may test, and whether an address is part of it",
		Long: `What you may test: the test period, the rules, and what is in and out of scope. With
addresses it says for each whether it is in scope, out of scope or on neither list. Then
ask, before you send anything there.

It compares what is written, and looks no name up: an address behind a name that is in
scope is on neither list unless somebody wrote it down. Another port or path than the one
in the scope isn't in scope either. - reads the addresses from the input, one on each line.

It ends with 0 when all are in scope, 10 when one is on neither list, and 11 when one is
out of scope. It stops nothing: flawtrail run doesn't look at the scope.`,
		Example: `  flawtrail scope
  flawtrail scope https://api.example.com/v2/orders 10.0.4.12
  flawtrail scope - --json < hosts.txt`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 1 && args[0] == "-" {
				b, err := io.ReadAll(io.LimitReader(a.in, 1<<20))
				if err != nil {
					return err
				}
				if args = strings.Fields(decode(b)); len(args) == 0 {
					return fail(exitUsage, "the input has no addresses")
				}
			}
			s, id, err := a.work(cmd.Context())
			if err != nil {
				return err
			}
			e, err := s.client.Engagement(cmd.Context(), id)
			if err != nil {
				return err
			}
			scope := scopeOf(e)
			if len(args) == 0 {
				return a.print(scope, func(w io.Writer) { a.brief(w, e) })
			}
			if when := periodNow(scope.TestPeriod.Start, scope.TestPeriod.End, a.now()); when != "" {
				a.say("%s Ask before you test.", when)
			}
			answers := make([]scopeAnswer, len(args))
			worst := 0
			for i, address := range args {
				answers[i] = scope.about(address)
				worst = max(worst, map[string]int{unlisted: exitMaybe, outOfScope: exitNothing}[answers[i].Answer])
			}
			others := scope.notCompared()
			if err := a.print(map[string]any{"answers": answers, "notCompared": others}, func(w io.Writer) { a.scopeAnswers(w, answers, others) }); err != nil {
				return err
			}
			if worst > 0 {
				return silent(worst)
			}
			return nil
		},
	}
}

func (a *app) scopeAnswers(w io.Writer, answers []scopeAnswer, others []flawtrail.ScopeItem) {
	said := map[string]cell{inScope: {"in scope", green}, outOfScope: {"out of scope", red}, unlisted: {"on neither list", yellow}}
	list := func(items []flawtrail.ScopeItem) string {
		lines := make([]string, len(items))
		for i, item := range items {
			lines[i] = itemLine(item)
		}
		return strings.Join(lines, "\n")
	}
	for i, one := range answers {
		if i > 0 {
			fmt.Fprintln(w)
		}
		c := said[one.Answer]
		fmt.Fprintf(w, "%s: %s\n", web.Plain(one.Address), a.paint(c.style, c.text))
		switch one.Answer {
		case inScope:
			a.facts(w, "  Because of", list(one.Because), "  But never test", list(one.Except))
		case outOfScope:
			a.facts(w, "  Because of", list(one.Because), "  But also in scope", list(one.Near))
			if len(one.Near) > 0 {
				fmt.Fprintln(w, "  It is on both lists. Ask which one counts.")
			}
		default:
			a.facts(w, "  In scope, but not the same", list(one.Near), "  Out of scope, and part of it", list(one.Except))
			fmt.Fprintln(w, "  Ask before you send anything there.")
		}
	}
	if len(others) > 0 {
		fmt.Fprintf(w, "\n%s\n", a.paint(bold, "Also out of scope, and no address, so read it yourself"))
		for _, item := range others {
			fmt.Fprintln(w, web.Plain("  "+itemLine(item)))
		}
	}
}

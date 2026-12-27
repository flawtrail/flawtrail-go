package cli

import (
	"net/netip"
	"regexp"
	"strings"
)

// target is one address in a field of the activity log: a name, or a network.
type target struct {
	host     string
	from, to netip.Addr
}

var (
	scheme    = regexp.MustCompile(`^[a-z][a-z0-9+.-]*://`)
	userinfo  = regexp.MustCompile(`^[^\s/@]*@`)
	cidr      = regexp.MustCompile(`^([0-9a-f.:]+)/(\d{1,3})$`)
	ipRange   = regexp.MustCompile(`^((\d+\.\d+\.\d+\.)\d+)-(\d+\.\d+\.\d+\.)?(\d+)$`)
	portEnd   = regexp.MustCompile(`:\d{1,5}$`)
	inBracket = regexp.MustCompile(`^\[(.+)\](?::\d+)?$`)
	hostName  = regexp.MustCompile(`^(?:\*\.)?[a-z0-9_-]+(?:\.[a-z0-9_-]+)*$`)
	onlyDigit = regexp.MustCompile(`^[\d.]+$`)
)

func address(s string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(s)
	// The same machine, whichever way it is written.
	return ip.Unmap(), err == nil && ip.Zone() == ""
}

// network is the first and the last address of 10.0.4.0/24.
func network(s string) (target, bool) {
	m := cidr.FindStringSubmatch(s)
	if m == nil {
		return target{}, false
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return target{}, false
	}
	p = p.Masked()
	last := p.Addr().AsSlice()
	for i := range last {
		for bit := range 8 {
			if i*8+bit >= p.Bits() {
				last[i] |= 0x80 >> bit
			}
		}
	}
	to, _ := netip.AddrFromSlice(last)
	return target{from: p.Addr().Unmap(), to: to.Unmap()}, true
}

// span is the first and the last address of 10.0.4.1-20.
func span(s string) (target, bool) {
	m := ipRange.FindStringSubmatch(s)
	if m == nil || (m[3] != "" && m[3] != m[2]) {
		return target{}, false
	}
	from, one := address(m[1])
	to, two := address(m[2] + m[4])
	return target{from: from, to: to}, one && two && !to.Less(from)
}

// readTarget reduces a word to the machine or the network it names, as Flawtrail does
// (packages/core/src/log-address.ts).
func readTarget(word string) (target, bool) {
	s := strings.TrimRight(word, `"')>,;`)
	if !strings.Contains(s, "]") {
		s = strings.TrimLeft(s, `"'(<[`)
	} else {
		s = strings.TrimLeft(s, `"'(<`)
	}
	s = strings.ToLower(s)
	link := scheme.FindString(s)
	s = userinfo.ReplaceAllString(s[len(link):], "")
	// After http:// the number is a path.
	if link == "" {
		if t, ok := network(s); ok {
			return t, true
		}
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if t, ok := span(s); ok {
		return t, true
	}
	if m := inBracket.FindStringSubmatch(s); m != nil {
		s = m[1]
	} else if _, ok := address(s); !ok {
		s = portEnd.ReplaceAllString(s, "")
	}
	if ip, ok := address(s); ok {
		return target{from: ip, to: ip}, true
	}
	s = strings.TrimSuffix(s, ".")
	return target{host: s}, hostName.MatchString(s) && !onlyDigit.MatchString(s)
}

func targetsIn(text string) []target {
	var out []target
	for _, w := range strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune(" \t\r\n,;|", r) }) {
		if t, ok := readTarget(w); ok {
			out = append(out, t)
		}
	}
	return out
}

func (t target) fits(o target) bool {
	if t.host != "" || o.host != "" {
		return t.host != "" && o.host != "" && (t.host == o.host || under(t.host, o.host) || under(o.host, t.host))
	}
	return t.from.Is4() == o.from.Is4() && !o.to.Less(t.from) && !t.to.Less(o.from)
}

func under(host, wildcard string) bool {
	rest, ok := strings.CutPrefix(wildcard, "*.")
	return ok && (host == rest || strings.HasSuffix(host, "."+rest))
}

// isAbout is whether a field says one of these addresses, a network it is in, or one in it.
func isAbout(field string, asked []target) bool {
	for _, t := range targetsIn(field) {
		for _, a := range asked {
			if t.fits(a) {
				return true
			}
		}
	}
	return false
}

package cli

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// when is a moment as somebody wrote it down.
type when struct {
	at time.Time
	// again is the second time the clocks showed this, on the night they were set back.
	again time.Time
	// day is whether only a date was given.
	day bool
}

var (
	wall     = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2})(?:[T ]+(\d{1,2}:\d{2}(?::\d{2})?)(?:[.,]\d+)?)?$`)
	clock    = regexp.MustCompile(`^\d{1,2}:\d{2}(?::\d{2})?$`)
	ago      = regexp.MustCompile(`^(\d{1,4})([smhdw])(?: ago)?$`)
	agoUnits = map[string]time.Duration{"s": time.Second, "m": time.Minute, "h": time.Hour, "d": 24 * time.Hour, "w": 7 * 24 * time.Hour}
)

const whenHelp = "write it as 2027-02-09 14:05, 2027-02-09T14:05:00Z, 2027-02-09, 14:05 (today) or 2h (two hours ago)"

// readTime reads a moment. zone is where the clock hangs, for one that doesn't say.
func readTime(text string, zone *time.Location, now time.Time) (when, error) {
	s := strings.TrimSpace(text)
	if at, err := time.Parse(time.RFC3339, strings.Replace(strings.ToUpper(s), " ", "T", 1)); err == nil {
		return when{at: at}, nil
	}
	if m := ago.FindStringSubmatch(s); m != nil {
		n, _ := strconv.Atoi(m[1])
		return when{at: now.Add(-time.Duration(n) * agoUnits[m[2]])}, nil
	}
	date, hour := now.In(zone).Format(time.DateOnly), s
	if m := wall.FindStringSubmatch(s); m != nil {
		date, hour = m[1], m[2]
	} else if !clock.MatchString(s) {
		return when{}, fail(exitUsage, "%q isn't a time: %s", text, whenHelp)
	}
	out := when{day: hour == ""}
	switch strings.Count(hour, ":") {
	case 0:
		hour = "00:00:00"
	case 1:
		hour += ":00"
	}
	// As if the clock showed UTC, and then as far off as the zone was, just before or just after.
	shown, err := time.Parse("2006-01-02 15:04:05", date+" "+hour)
	if err != nil {
		return when{}, fail(exitUsage, "%q isn't a time: %s", text, whenHelp)
	}
	var found []time.Time
	for _, near := range []time.Duration{-24 * time.Hour, 24 * time.Hour} {
		_, offset := shown.Add(near).In(zone).Zone()
		at := shown.Add(-time.Duration(offset) * time.Second)
		if _, there := at.In(zone).Zone(); there == offset && !slices.ContainsFunc(found, at.Equal) {
			found = append(found, at)
		}
	}
	slices.SortFunc(found, time.Time.Compare)
	switch len(found) {
	case 0:
		return when{}, fail(exitUsage, "there was no %q in %s: the clocks were set forward past it. Add the difference to UTC, as in 2027-03-28T02:30:00+01:00", text, zone)
	case 2:
		out.again = found[1]
	}
	out.at = found[0]
	return out, nil
}

package protocol

import (
	"maps"
	"math"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Sanitizer repairs or drops the parts of a message that Validate would
// reject, so ONE bad item never costs the whole frame. Before 1.14.4 an
// SNMP text with a control character, a description longer than 255
// characters, invalid UTF-8 or an odd mount or interface name made Encode
// refuse the entire tick — every check of the host, every time.
//
// The rules are the ones Validate applies (same regexes and limits as the
// gateway's schemas.ts): free text is made valid UTF-8, control characters
// become spaces (newline and tab stay where multiline text allows them) and
// it is cut to the limit in runes; an entry whose NAME fails its pattern
// (plugin, series name, label or value key) or whose number is not finite is
// dropped, as are entries beyond a list's limit. The repair is
// deterministic, so a check and its discovery item end up with the same item.
//
// Sanitize returns how many entries were dropped or changed; the transport
// logs it. What cannot be repaired (time, target, an empty list) is left for
// Validate to reject.
type Sanitizer interface {
	Sanitize() int
}

// CleanLine makes s a valid single-line text of at most maxRunes runes.
func CleanLine(s string, maxRunes int) string {
	return clean(s, maxRunes, false)
}

// CleanMultiline is CleanLine for check output: newlines and tabs stay.
func CleanMultiline(s string, maxRunes int) string {
	return clean(s, maxRunes, true)
}

func clean(s string, maxRunes int, multi bool) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	if strings.IndexFunc(s, func(r rune) bool { return badControl(r, multi) }) >= 0 {
		s = strings.Map(func(r rune) rune {
			if badControl(r, multi) {
				return ' '
			}
			return r
		}, s)
	}
	if utf8.RuneCountInString(s) > maxRunes {
		n := 0
		for i := range s {
			if n == maxRunes {
				return s[:i]
			}
			n++
		}
	}
	return s
}

func badControl(r rune, multi bool) bool {
	return unicode.IsControl(r) && (!multi || (r != '\n' && r != '\t'))
}

// fix replaces *s with its cleaned form and counts a change.
func fix(s *string, maxRunes int, multi bool, n *int) {
	if c := clean(*s, maxRunes, multi); c != *s {
		*s = c
		*n++
	}
}

func isFinite(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) }

// Sanitize implements Sanitizer.
func (m *Hello) Sanitize() int {
	n := 0
	fix(&m.Hostname, MaxShortText, false, &n)
	fix(&m.OS.Name, MaxShortText, false, &n)
	fix(&m.OS.Version, MaxShortText, false, &n)
	fix(&m.OS.Kernel, MaxShortText, false, &n)
	fix(&m.OS.Arch, 32, false, &n)
	return n
}

// Sanitize implements Sanitizer.
func (m *Metrics) Sanitize() int {
	n := 0
	out := m.Series[:0]
	for _, s := range m.Series {
		if !metricNameRE.MatchString(s.Name) || !isFinite(s.Value) {
			n++
			continue
		}
		n += sanitizeLabels(&s.Labels)
		out = append(out, s)
	}
	m.Series = capList(out, MaxSeries, &n)
	return n
}

// sanitizeLabels drops labels with an invalid key, cleans the values and
// keeps at most MaxLabels (the first in key order — deterministic).
func sanitizeLabels(l *map[string]string) int {
	n := 0
	for _, k := range slices.Sorted(maps.Keys(*l)) {
		if !labelKeyRE.MatchString(k) {
			delete(*l, k)
			n++
			continue
		}
		v := (*l)[k]
		if c := clean(v, MaxLabelValue, false); c != v {
			(*l)[k] = c
			n++
		}
	}
	if len(*l) > MaxLabels {
		for _, k := range slices.Sorted(maps.Keys(*l))[MaxLabels:] {
			delete(*l, k)
			n++
		}
	}
	return n
}

// Sanitize implements Sanitizer.
func (m *Checks) Sanitize() int {
	n := 0
	out := m.Results[:0]
	for _, r := range m.Results {
		if !pluginRE.MatchString(r.Plugin) || (r.State != nil && (*r.State < StateOK || *r.State > StateUnknown)) {
			n++
			continue
		}
		fix(&r.Item, MaxItemLen, false, &n)
		fix(&r.Summary, MaxSummary, true, &n)
		for _, k := range slices.Sorted(maps.Keys(r.Values)) {
			if !labelKeyRE.MatchString(k) || !isFinite(r.Values[k]) {
				delete(r.Values, k)
				n++
			}
		}
		if len(r.Values) > MaxValues {
			for _, k := range slices.Sorted(maps.Keys(r.Values))[MaxValues:] {
				delete(r.Values, k)
				n++
			}
		}
		perf := r.Perf[:0]
		for _, p := range r.Perf {
			fix(&p.Name, 64, false, &n)
			fix(&p.Unit, 16, false, &n)
			if p.Name == "" || !isFinite(p.Value) {
				n++
				continue
			}
			for _, v := range []**float64{&p.Warn, &p.Crit, &p.Min, &p.Max} {
				if *v != nil && !isFinite(**v) {
					*v = nil
					n++
				}
			}
			perf = append(perf, p)
		}
		r.Perf = capList(perf, MaxPerf, &n)
		if r.State == nil && len(r.Values) == 0 && len(r.Perf) == 0 {
			n++
			continue
		}
		out = append(out, r)
	}
	m.Results = capList(out, MaxResults, &n)
	return n
}

// Sanitize implements Sanitizer.
func (m *Discovery) Sanitize() int {
	n := 0
	seen := make(map[[2]string]bool, len(m.Items))
	out := m.Items[:0]
	for _, it := range m.Items {
		if !pluginRE.MatchString(it.Plugin) {
			n++
			continue
		}
		fix(&it.Item, MaxItemLen, false, &n)
		fix(&it.Description, MaxShortText, false, &n)
		// Two names that differ only in what was cut or replaced are one
		// item now; the second would make the whole list invalid.
		key := [2]string{it.Plugin, it.Item}
		if seen[key] {
			n++
			continue
		}
		seen[key] = true
		out = append(out, it)
	}
	m.Items = capList(out, MaxItems, &n)
	return n
}

// Sanitize implements Sanitizer.
func (m *UpdateResult) Sanitize() int {
	n := 0
	fix(&m.Error, MaxSummary, true, &n)
	return n
}

// Sanitize implements Sanitizer.
func (m *SourceStatus) Sanitize() int {
	n := 0
	fix(&m.Error, MaxSummary, true, &n)
	if !m.OK && strings.TrimSpace(m.Error) == "" {
		m.Error = "poll failed"
		n++
	}
	fix(&m.SysName, MaxShortText, false, &n)
	fix(&m.SysObjectID, MaxShortText, false, &n)
	fix(&m.Vendor, 32, false, &n)
	return n
}

func capList[T any](s []T, maxLen int, n *int) []T {
	if len(s) > maxLen {
		*n += len(s) - maxLen
		return s[:maxLen]
	}
	return s
}

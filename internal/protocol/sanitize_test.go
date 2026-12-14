package protocol

import (
	"encoding/json/v2"
	"math"
	"os"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestCleanLine(t *testing.T) {
	cases := []struct{ in, want string }{
		{"plain", "plain"},
		{"bell\a", "bell "},
		{"tab\there", "tab here"},
		{"bad \xff\xfe utf8", "bad � utf8"},
		{"c1 \u0085 control", "c1   control"},
	}
	for _, c := range cases {
		if got := CleanLine(c.in, MaxShortText); got != c.want {
			t.Errorf("CleanLine(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	// Cut in runes, never inside one: 300 × "ä" (2 bytes each) → 255 runes, valid UTF-8.
	long := CleanLine(strings.Repeat("ä", 300), MaxShortText)
	if utf8.RuneCountInString(long) != MaxShortText || !utf8.ValidString(long) {
		t.Errorf("cut to %d runes, valid %v", utf8.RuneCountInString(long), utf8.ValidString(long))
	}
	if got := CleanMultiline("line1\nline2\tx\a", MaxSummary); got != "line1\nline2\tx " {
		t.Errorf("CleanMultiline kept the wrong characters: %q", got)
	}
}

func TestSanitizeChecksKeepsTheGoodResults(t *testing.T) {
	ok := StateOK
	bad := State(7)
	m := &Checks{Time: 1, Results: []CheckResult{
		{Plugin: "df", Item: "/mnt/" + strings.Repeat("x", 300), Values: map[string]float64{"used_pct": 50}},
		{Plugin: "Bad Plugin", State: &ok},
		{Plugin: "cpu", State: &bad},
		{Plugin: "snmp.if", Item: "port\x00 1", Summary: "up\n\x1b[31mred", State: &ok},
		{Plugin: "mem", Values: map[string]float64{"Bad-Key": 1, "nan": math.NaN()}}, // nothing valid left
		{Plugin: "load", Perf: []Perf{{Name: "", Value: 1}, {Name: "l1\a", Value: 2, Warn: ptr(math.Inf(1))}}},
	}}
	n := m.Sanitize()
	if err := m.Validate(); err != nil {
		t.Fatalf("still invalid after Sanitize: %v", err)
	}
	if len(m.Results) != 3 {
		t.Fatalf("kept %d results, want 3: %+v", len(m.Results), m.Results)
	}
	if got := m.Results[1]; got.Item != "port  1" || got.Summary != "up\n [31mred" {
		t.Errorf("snmp.if result %+v", got)
	}
	if p := m.Results[2].Perf; len(p) != 1 || p[0].Name != "l1 " || p[0].Warn != nil {
		t.Errorf("perf %+v", p)
	}
	if n == 0 {
		t.Error("Sanitize reported no changes")
	}
}

func TestSanitizeMetricsLabels(t *testing.T) {
	labels := map[string]string{"mount": "/srv/\a" + strings.Repeat("y", 300), "Bad": "x"}
	for i := range 20 {
		labels["l"+string(rune('a'+i))] = "v"
	}
	m := &Metrics{Time: 1, Series: []Sample{
		{Name: "fs.used_bytes", Labels: labels, Value: 1},
		{Name: "Bad Name", Value: 1},
		{Name: "cpu.util", Value: math.NaN()},
	}}
	m.Sanitize()
	if err := m.Validate(); err != nil {
		t.Fatalf("still invalid after Sanitize: %v", err)
	}
	if len(m.Series) != 1 || len(m.Series[0].Labels) != MaxLabels {
		t.Errorf("series %d, labels %d", len(m.Series), len(m.Series[0].Labels))
	}
}

func TestSanitizeDiscoveryDeduplicatesAfterCut(t *testing.T) {
	base := "/mnt/" + strings.Repeat("z", 300)
	m := &Discovery{Time: 1, Items: []DiscoveredItem{
		{Plugin: "df", Item: base + "a", Description: "Filesystem " + base + "a"},
		{Plugin: "df", Item: base + "b", Description: "Filesystem " + base + "b"},
		{Plugin: "if", Item: "eth\x7f0"},
	}}
	m.Sanitize()
	if err := m.Validate(); err != nil {
		t.Fatalf("still invalid after Sanitize: %v", err)
	}
	if len(m.Items) != 2 {
		t.Errorf("items %d, want 2 (the two cut names are one now)", len(m.Items))
	}
}

// SNMP strings come from the device: control characters, overlong text and
// invalid UTF-8 are all real.
func TestSanitizeSourceStatus(t *testing.T) {
	m := &SourceStatus{
		Time: 1, Source: strings.Repeat("a", 24), Target: strings.Repeat("b", 24),
		OK: true, SysName: "sw\x00itch\xff", SysObjectID: strings.Repeat("1.", 200), Vendor: strings.Repeat("v", 40),
	}
	m.Sanitize()
	if err := m.Validate(); err != nil {
		t.Fatalf("still invalid after Sanitize: %v", err)
	}
	failed := &SourceStatus{Time: 1, Source: strings.Repeat("a", 24), Target: strings.Repeat("b", 24), Error: "\a"}
	failed.Sanitize()
	if err := failed.Validate(); err != nil {
		t.Fatalf("failed poll still invalid: %v", err)
	}
}

// The contract fixture the gateway rejects becomes valid after Sanitize —
// the same rule on both sides (schemas.ts ↔ messages.go).
func TestSanitizeRepairsTheControlCharFixture(t *testing.T) {
	raw, err := os.ReadFile("testdata/invalid/agent/checks_control_char.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := DecodeFromAgent(raw); err == nil {
		t.Fatal("fixture must be invalid as it is")
	}
	var env struct {
		Data Checks `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	env.Data.Sanitize()
	if err := env.Data.Validate(); err != nil {
		t.Errorf("after Sanitize: %v", err)
	}
}

func ptr(v float64) *float64 { return &v }

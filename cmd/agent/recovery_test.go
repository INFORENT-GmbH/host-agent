package main

import (
	"testing"
	"time"
)

// The Windows service sets its own recovery actions at every start and writes
// them only when they differ (recovery.go): an MSI install has none, and an
// install that has them must not be rewritten at every start.
func TestRecoveryUpToDate(t *testing.T) {
	want := []recoveryStep{{true, 10 * time.Second}, {true, 60 * time.Second}}
	cases := []struct {
		name  string
		have  []recoveryStep
		reset uint32
		ok    bool
	}{
		{"MSI install: no actions at all", nil, 0, false},
		{"already set by service install", want, 86400, true},
		{"different reset period", want, 3600, false},
		{"only one restart", want[:1], 86400, false},
		{"first action does nothing", []recoveryStep{{false, 0}, {true, 60 * time.Second}}, 86400, false},
		{"other delay", []recoveryStep{{true, 5 * time.Second}, {true, 60 * time.Second}}, 86400, false},
	}
	for _, c := range cases {
		if got := recoveryUpToDate(c.have, c.reset); got != c.ok {
			t.Errorf("%s: recoveryUpToDate = %v, want %v", c.name, got, c.ok)
		}
	}
}

func TestWantRecoveryRestarts(t *testing.T) {
	if len(wantRecovery) == 0 {
		t.Fatal("no recovery actions wanted")
	}
	for i, s := range wantRecovery {
		if !s.Restart || s.Delay <= 0 {
			t.Errorf("step %d: %+v — every step must restart after a delay", i, s)
		}
	}
}

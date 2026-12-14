package main

import "time"

// Recovery actions of the Windows service: restart the agent if it ever
// dies. A monitoring agent that stays down after one crash is worse than no
// monitoring, because the host looks quiet rather than broken.
//
// The MSI registers the service without them (wixl cannot write the
// ServiceConfig failure actions), and only `service install` set them — so
// every MSI install, and every host updated from such an install, ran without
// a restart. The agent therefore checks them itself each time the service
// starts (run_windows.go) and writes them only when they differ: that also
// heals hosts installed before, at the first start of the new version.
//
// The verdict lives here, untagged, so the Linux tests cover it; the SCM calls
// are in service_windows.go.

// recoveryStep is one failure action: restart after delay, or (restart false)
// nothing.
type recoveryStep struct {
	Restart bool
	Delay   time.Duration
}

// wantRecovery: first failure restarts after 10 s, every later one after
// 60 s (Windows repeats the last action).
var wantRecovery = []recoveryStep{
	{Restart: true, Delay: 10 * time.Second},
	{Restart: true, Delay: 60 * time.Second},
}

// wantRecoveryResetS: the failure count starts over after a day without one.
const wantRecoveryResetS uint32 = 86400

// recoveryUpToDate reports whether the service already has the wanted
// actions and reset period — then nothing is written.
func recoveryUpToDate(have []recoveryStep, resetS uint32) bool {
	if resetS != wantRecoveryResetS || len(have) != len(wantRecovery) {
		return false
	}
	for i, w := range wantRecovery {
		if have[i] != w {
			return false
		}
	}
	return true
}

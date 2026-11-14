//go:build linux

package checks

import "github.com/INFORENT-GmbH/host-agent/internal/smart"

// Default returns the built-in Linux checks. The SMART check owns a scanner
// the agent loop also reads for the `disks` inventory (agent.smartScanner).
func Default() []Check {
	return []Check{
		loadCheck{},
		&cpuUtilCheck{},
		memCheck{},
		uptimeCheck{},
		timeSyncCheck{},
		dfCheck{},
		&ifCheck{},
		&systemdCheck{},
		&aptCheck{},
		rebootCheck{},
		NewSmart(smart.NewScanner()),
	}
}

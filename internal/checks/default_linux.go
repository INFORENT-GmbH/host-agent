//go:build linux

package checks

import (
	"github.com/INFORENT-GmbH/host-agent/internal/kernlog"
	"github.com/INFORENT-GmbH/host-agent/internal/smart"
)

// Default returns the built-in Linux checks. The SMART check owns a scanner
// the agent loop also reads for the `disks` inventory (agent.smartScanner);
// mdraid (/proc/mdstat) and ioerrors (/dev/kmsg) are the rest of the disk
// health (Agent 1.14.0).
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
		mdraidCheck{},
		NewIOErrors(&kernlog.Kmsg{}, nil),
	}
}

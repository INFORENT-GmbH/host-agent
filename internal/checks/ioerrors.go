package checks

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/INFORENT-GmbH/host-agent/internal/kernlog"
	"github.com/INFORENT-GmbH/host-agent/internal/protocol"
)

// KernelLog is what the ioerrors check reads: the kernel log counts and the
// disks of the host (kernlog.Kmsg on Linux; a fake in tests).
type KernelLog interface {
	Poll() error
	Err() error
	Tracker() *kernlog.Tracker
	Disks() []string
}

// IOErrorsCheck reports one service per whole disk (plugin `ioerrors`, item
// = sda, nvme0 — the names of the `disks` inventory): kernel I/O errors,
// medium errors and resets of the last 24 h and since boot. Every disk of
// /sys/block is an item, healthy ones say "none" — a disk that fails later
// is then no surprise service; a disk with errors that vanished from
// /sys/block stays an item while it has errors. Without a readable kernel log
// there are no items (nothing to judge, no permanent "unknown").
type IOErrorsCheck struct {
	log KernelLog

	mu     sync.Mutex
	warned bool
	onErr  func(error)
}

// NewIOErrors returns the check on a kernel log; onErr hears the first time
// the log cannot be read (nil = silent).
func NewIOErrors(l KernelLog, onErr func(error)) *IOErrorsCheck {
	return &IOErrorsCheck{log: l, onErr: onErr}
}

func (*IOErrorsCheck) Plugin() string { return "ioerrors" }

// disks polls the log and lists the items with their counts.
func (c *IOErrorsCheck) disks(now time.Time) ([]string, map[string]kernlog.Stats, bool) {
	if err := c.log.Poll(); err != nil && c.log.Err() != nil {
		c.mu.Lock()
		first := !c.warned
		c.warned = true
		c.mu.Unlock()
		if first && c.onErr != nil {
			c.onErr(err)
		}
		return nil, nil, false
	}
	stats := c.log.Tracker().Stats(now)
	names := c.log.Disks()
	for d, s := range stats {
		if s.Boot > 0 && !slices.Contains(names, d) {
			names = append(names, d)
		}
	}
	slices.Sort(names)
	if len(names) > kernlogMaxItems {
		names = names[:kernlogMaxItems]
	}
	return names, stats, true
}

// kernlogMaxItems: a storage shelf beyond this wants its own answer.
const kernlogMaxItems = 256

func (c *IOErrorsCheck) Discover(context.Context) ([]protocol.DiscoveredItem, error) {
	names, _, ok := c.disks(time.Now())
	if !ok {
		return nil, nil
	}
	items := make([]protocol.DiscoveredItem, 0, len(names))
	for _, n := range names {
		items = append(items, protocol.DiscoveredItem{Plugin: "ioerrors", Item: n, Description: "I/O errors " + n})
	}
	return items, nil
}

func (c *IOErrorsCheck) Run(_ context.Context, now time.Time) ([]protocol.CheckResult, error) {
	names, stats, ok := c.disks(now)
	if !ok {
		return nil, nil
	}
	out := make([]protocol.CheckResult, 0, len(names))
	for _, n := range names {
		out = append(out, protocol.CheckResult{Plugin: "ioerrors", Item: n, Values: ioErrorValues(stats[n], now)})
	}
	return out, nil
}

func ioErrorValues(s kernlog.Stats, now time.Time) map[string]float64 {
	v := map[string]float64{
		"errors_boot": float64(s.Boot),
		"io_24h":      float64(s.IO),
		"medium_24h":  float64(s.Medium),
		"reset_24h":   float64(s.Reset),
	}
	if !s.Last.IsZero() {
		h := now.Sub(s.Last).Hours()
		if h < 0 {
			h = 0
		}
		v["last_age_h"] = float64(int64(h*10)) / 10
	}
	return v
}

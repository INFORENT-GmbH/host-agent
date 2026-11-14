package checks

import (
	"context"
	"strings"
	"time"

	"github.com/INFORENT-GmbH/host-agent/internal/protocol"
	"github.com/INFORENT-GmbH/host-agent/internal/smart"
)

// SmartCheck reports one service per physical disk (plugin `smart`, item =
// the disk's identity). It reads the shared scanner, which runs smartctl at
// most once per inventory interval; the gateway judges the values
// (shared/src/hostChecks → smart). Without smartctl there are no items — the
// `disks` inventory says why.
type SmartCheck struct {
	scanner *smart.Scanner
}

// NewSmart returns the check on top of a scanner the agent also uses for
// the `disks` inventory.
func NewSmart(s *smart.Scanner) *SmartCheck { return &SmartCheck{scanner: s} }

// Scanner exposes the shared scanner to the agent loop.
func (c *SmartCheck) Scanner() *smart.Scanner { return c.scanner }

func (*SmartCheck) Plugin() string { return "smart" }

func (c *SmartCheck) Discover(ctx context.Context) ([]protocol.DiscoveredItem, error) {
	snap, _ := c.scanner.Last()
	if snap == nil {
		snap = c.scanner.Get(ctx, time.Now())
	}
	items := make([]protocol.DiscoveredItem, 0, len(snap.Disks))
	for _, d := range snap.Disks {
		items = append(items, protocol.DiscoveredItem{Plugin: "smart", Item: d.ID, Description: Summary(smartDescription(d))})
	}
	return items, nil
}

func (c *SmartCheck) Run(ctx context.Context, now time.Time) ([]protocol.CheckResult, error) {
	snap := c.scanner.Get(ctx, now)
	out := make([]protocol.CheckResult, 0, len(snap.Disks))
	for _, d := range snap.Disks {
		out = append(out, protocol.CheckResult{Plugin: "smart", Item: d.ID, Values: smartValues(d, now)})
	}
	return out, nil
}

func smartDescription(d smart.Disk) string {
	desc := "SMART " + strings.TrimSpace(d.Model+" "+d.Serial)
	if len(desc) > protocol.MaxShortText {
		desc = desc[:protocol.MaxShortText]
	}
	return desc
}

// smartValues are raw numbers only; a value smartctl did not report is left
// out (the judge treats it as unknown, not as 0).
func smartValues(d smart.Disk, now time.Time) map[string]float64 {
	v := map[string]float64{}
	if d.SmartPassed != nil {
		v["passed"] = boolValue(*d.SmartPassed)
	}
	v["hdd"] = boolValue(d.Kind == "hdd")
	put := func(k string, p *int64) {
		if p != nil {
			v[k] = float64(*p)
		}
	}
	putF := func(k string, p *float64) {
		if p != nil {
			v[k] = *p
		}
	}
	putF("temp_c", d.TempC)
	putF("wear_pct", d.WearPct)
	put("reallocated", d.Reallocated)
	put("pending", d.Pending)
	put("uncorrectable", d.Uncorrectable)
	put("media_errors", d.MediaErrors)
	put("crit_warning", d.CritWarning)
	putF("spare_pct", d.SparePct)
	putF("spare_threshold_pct", d.SpareThresh)
	put("power_on_hours", d.PowerOnH)
	if d.RisingAt > 0 {
		h := now.Sub(time.UnixMilli(d.RisingAt)).Hours()
		if h < 0 {
			h = 0
		}
		v["rising_age_h"] = float64(int64(h*10)) / 10
	}
	if d.Standby {
		v["standby"] = 1
	}
	return v
}

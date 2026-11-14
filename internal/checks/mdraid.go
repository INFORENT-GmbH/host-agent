package checks

import (
	"context"
	"strings"
	"time"

	"github.com/INFORENT-GmbH/host-agent/internal/mdraid"
	"github.com/INFORENT-GmbH/host-agent/internal/protocol"
)

// mdraidCheck reports one service per Linux software RAID array (plugin
// `mdraid`, item = md0). Values are raw slot and member counts plus a running
// sync; the gateway judges them (shared/src/hostChecks → mdraid: degraded or
// inactive = crit, resync/recovery/reshape = warn). The summary carries
// level, slot map and members — the judge puts its verdict in front.
type mdraidCheck struct {
	read func() ([]mdraid.Array, error) // nil = mdraid.Read
}

func (mdraidCheck) Plugin() string { return "mdraid" }

func (c mdraidCheck) arrays() ([]mdraid.Array, error) {
	if c.read != nil {
		return c.read()
	}
	return mdraid.Read()
}

func (c mdraidCheck) Discover(context.Context) ([]protocol.DiscoveredItem, error) {
	as, err := c.arrays()
	if err != nil {
		return nil, err
	}
	items := make([]protocol.DiscoveredItem, 0, len(as))
	for _, a := range as {
		desc := "RAID " + a.Name
		if a.Level != "" {
			desc += " (" + a.Level + ")"
		}
		items = append(items, protocol.DiscoveredItem{Plugin: "mdraid", Item: a.Name, Description: Summary(desc)})
	}
	return items, nil
}

func (c mdraidCheck) Run(_ context.Context, _ time.Time) ([]protocol.CheckResult, error) {
	as, err := c.arrays()
	if err != nil {
		return nil, err
	}
	out := make([]protocol.CheckResult, 0, len(as))
	for _, a := range as {
		out = append(out, protocol.CheckResult{Plugin: "mdraid", Item: a.Name, Values: mdraidValues(a), Summary: mdraidText(a)})
	}
	return out, nil
}

func mdraidValues(a mdraid.Array) map[string]float64 {
	v := map[string]float64{
		"members":  float64(len(a.Members)),
		"failed":   float64(a.Failed()),
		"spares":   float64(a.Spares()),
		"inactive": boolValue(a.Inactive),
	}
	if a.Total > 0 {
		v["total"] = float64(a.Total)
		v["active"] = float64(a.Active)
		v["degraded"] = float64(a.Degraded())
	}
	if a.Sync != mdraid.SyncNone {
		v["sync"] = float64(a.Sync)
		if a.Pending {
			v["sync_pending"] = 1
		} else {
			v["sync_pct"] = a.Pct
		}
		if a.FinishMin > 0 {
			v["finish_min"] = a.FinishMin
		}
	}
	if a.ReadOnly {
		v["read_only"] = 1
	}
	return v
}

// mdraidText: "raid1 [U_] sdb1 sda1(F)" — what an admin reads in mdstat.
func mdraidText(a mdraid.Array) string {
	parts := make([]string, 0, len(a.Members)+2)
	if a.Level != "" {
		parts = append(parts, a.Level)
	}
	if a.Map != "" {
		parts = append(parts, a.Map)
	}
	for _, m := range a.Members {
		s := m.Name
		switch {
		case m.Failed:
			s += "(F)"
		case m.Spare:
			s += "(S)"
		case m.Journal:
			s += "(J)"
		}
		parts = append(parts, s)
	}
	return Summary(strings.Join(parts, " "))
}

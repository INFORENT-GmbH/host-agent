package checks

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/INFORENT-GmbH/host-agent/internal/kernlog"
	"github.com/INFORENT-GmbH/host-agent/internal/mdraid"
)

func mdFixture(t *testing.T, name string) func() ([]mdraid.Array, error) {
	b, err := os.ReadFile(filepath.Join("..", "mdraid", "testdata", name)) // #nosec G304 -- fixed test fixtures
	if err != nil {
		t.Fatal(err)
	}
	return func() ([]mdraid.Array, error) { return mdraid.Parse(b), nil }
}

func TestMdraidCheck(t *testing.T) {
	c := mdraidCheck{read: mdFixture(t, "degraded.txt")}
	items, err := c.Discover(context.Background())
	if err != nil || len(items) != 2 || items[0].Item != "md127" || items[0].Description != "RAID md127 (raid5)" {
		t.Fatalf("items %+v err %v", items, err)
	}
	res, err := c.Run(context.Background(), time.Now())
	if err != nil || len(res) != 2 {
		t.Fatalf("results %+v err %v", res, err)
	}
	r := res[1] // md0
	if r.Item != "md0" || r.Values["total"] != 2 || r.Values["active"] != 1 || r.Values["degraded"] != 1 || r.Values["failed"] != 1 {
		t.Errorf("md0 %+v", r)
	}
	if r.Summary != "raid1 [_U] sdb2 sda2(F)" || r.State != nil {
		t.Errorf("md0 summary %q state %v", r.Summary, r.State)
	}

	res, _ = mdraidCheck{read: mdFixture(t, "resync.txt")}.Run(context.Background(), time.Now())
	got := map[string]map[string]float64{}
	for _, r := range res {
		got[r.Item] = r.Values
	}
	if v := got["md2"]; v["sync"] != mdraid.SyncResync || v["sync_pct"] != 8.9 || v["finish_min"] != 148.3 || v["degraded"] != 0 {
		t.Errorf("md2 %v", v)
	}
	if v := got["md0"]; v["sync_pending"] != 1 || v["sync_pct"] != 0 {
		t.Errorf("md0 %v", v)
	}
	if v := got["md4"]; v["total"] != 0 || v["members"] != 2 {
		t.Errorf("raid0 without slots %v", v)
	}
	if v := got["md127"]; v["inactive"] != 1 {
		t.Errorf("md127 %v", v)
	}

	// No md driver: no items, no error.
	if items, err := (mdraidCheck{read: func() ([]mdraid.Array, error) { return nil, nil }}).Discover(context.Background()); err != nil || len(items) != 0 {
		t.Errorf("%+v %v", items, err)
	}
}

type fakeKernelLog struct {
	tr    *kernlog.Tracker
	disks []string
	err   error
}

func (f *fakeKernelLog) Poll() error               { return f.err }
func (f *fakeKernelLog) Err() error                { return f.err }
func (f *fakeKernelLog) Tracker() *kernlog.Tracker { return f.tr }
func (f *fakeKernelLog) Disks() []string           { return append([]string(nil), f.disks...) }

func TestIOErrorsCheck(t *testing.T) {
	boot := time.Now().Add(-48 * time.Hour)
	now := time.Now()
	tr := kernlog.NewTracker(boot)
	for i, msg := range []string{
		"critical medium error, dev sdb, sector 16 op 0x0:(READ) flags 0x0 phys_seg 1 prio class 0",
		"I/O error, dev sdb, sector 24 op 0x0:(READ) flags 0x0 phys_seg 1 prio class 0",
		"I/O error, dev sdz, sector 24 op 0x0:(READ) flags 0x0 phys_seg 1 prio class 0", // gone from /sys/block
	} {
		tr.Add(kernlog.Record{Seq: uint64(i + 1), Mono: now.Add(-2 * time.Hour).Sub(boot), Msg: msg})
	}
	log := &fakeKernelLog{tr: tr, disks: []string{"sdb", "sda", "nvme0"}}
	c := NewIOErrors(log, nil)
	items, _ := c.Discover(context.Background())
	var names []string
	for _, it := range items {
		names = append(names, it.Item)
	}
	if len(names) != 4 || names[0] != "nvme0" || names[3] != "sdz" || items[1].Description != "I/O errors sda" {
		t.Fatalf("items %+v", items)
	}
	res, _ := c.Run(context.Background(), now)
	by := map[string]map[string]float64{}
	for _, r := range res {
		by[r.Item] = r.Values
	}
	if v := by["sdb"]; v["errors_boot"] != 2 || v["io_24h"] != 1 || v["medium_24h"] != 1 || v["reset_24h"] != 0 || v["last_age_h"] != 2 {
		t.Errorf("sdb %v", v)
	}
	if v := by["sda"]; v["errors_boot"] != 0 || v["io_24h"] != 0 {
		t.Errorf("sda %v", v)
	}
	if _, has := by["sda"]["last_age_h"]; has {
		t.Error("healthy disk with an error age")
	}

	// Unreadable log: no items, one notice.
	var notices int
	bad := NewIOErrors(&fakeKernelLog{tr: kernlog.NewTracker(boot), err: errors.New("operation not permitted")}, func(error) { notices++ })
	if items, _ := bad.Discover(context.Background()); len(items) != 0 {
		t.Errorf("items without a log %+v", items)
	}
	if res, _ := bad.Run(context.Background(), now); len(res) != 0 {
		t.Errorf("results without a log %+v", res)
	}
	if notices != 1 {
		t.Errorf("%d notices", notices)
	}
}

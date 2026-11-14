package checks

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/INFORENT-GmbH/host-agent/internal/protocol"
	"github.com/INFORENT-GmbH/host-agent/internal/smart"
)

func smartFixtureRunner(t *testing.T) smart.Runner {
	files := map[string]string{"/dev/sda": "ata_ssd.json", "/dev/sdb": "ata_hdd.json", "/dev/nvme0": "nvme.json"}
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join("..", "smart", "testdata", name)) // #nosec G304 -- fixed test fixtures
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	return func(_ context.Context, args ...string) ([]byte, error) {
		if args[0] == "--scan-open" {
			return read("scan.json"), nil
		}
		if f, ok := files[args[len(args)-1]]; ok {
			return read(f), nil
		}
		return nil, errors.New("no device")
	}
}

func TestSmartCheck(t *testing.T) {
	c := NewSmart(smart.NewScannerWith(smartFixtureRunner(t), func(string) (string, error) { return "/usr/sbin/smartctl", nil }))
	now := time.Now()
	res, err := c.Run(context.Background(), now)
	if err != nil || len(res) != 3 {
		t.Fatalf("results %+v err %v", res, err)
	}
	items, err := c.Discover(context.Background())
	if err != nil || len(items) != 3 {
		t.Fatalf("items %+v", items)
	}
	for i, r := range res {
		if r.Plugin != "smart" || r.Item != items[i].Item || r.State != nil {
			t.Errorf("result %d %+v vs item %+v", i, r, items[i])
		}
		if err := (&protocol.Checks{Time: now.UnixMilli(), Results: []protocol.CheckResult{r}}).Validate(); err != nil {
			t.Errorf("invalid result: %v", err)
		}
	}
	hdd := res[0]
	for _, r := range res {
		if r.Values["hdd"] == 1 {
			hdd = r
		}
	}
	if hdd.Values["reallocated"] != 8 || hdd.Values["pending"] != 1 || hdd.Values["passed"] != 1 || hdd.Values["temp_c"] != 38 {
		t.Errorf("hdd values %v", hdd.Values)
	}
	if _, ok := hdd.Values["wear_pct"]; ok {
		t.Error("an HDD reports no wear")
	}
	if items[0].Description == "" {
		t.Error("description missing")
	}
}

func TestSmartCheckWithoutSmartctl(t *testing.T) {
	c := NewSmart(smart.NewScannerWith(nil, func(string) (string, error) { return "", errors.New("nope") }))
	res, err := c.Run(context.Background(), time.Now())
	if err != nil || len(res) != 0 {
		t.Errorf("results %+v err %v", res, err)
	}
	items, _ := c.Discover(context.Background())
	if len(items) != 0 {
		t.Errorf("items %+v", items)
	}
}

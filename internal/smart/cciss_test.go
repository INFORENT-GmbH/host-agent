package smart

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// HP Smart Array (hpsa): `--scan-open` lists nothing; the physical disks answer only to `-d cciss,N` on a logical
// volume of the controller. Fixtures from tr-fra8-px1 (DL380 G7, P410i): SATA SSD, SAS HDD, the SAS expander card
// (no capacity) and an empty bay.
func fakeSys(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, sd := range []string{"sda", "sdb"} {
		real := filepath.Join(root, "sys", "devices", "pci0000:00", "host0", "target0:1:0", "0:1:0:"+sd)
		if err := os.MkdirAll(real, 0o750); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(real, "vendor"), []byte("HP      \n"), 0o600)
		_ = os.WriteFile(filepath.Join(real, "model"), []byte("LOGICAL VOLUME  \n"), 0o600)
		blk := filepath.Join(root, "sys", "block", sd)
		if err := os.MkdirAll(blk, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(real, filepath.Join(blk, "device")); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestCcissDisksBehindSmartArray(t *testing.T) {
	probes := []string{}
	byBay := map[string]string{"cciss,0": "cciss_ata_ssd.json", "cciss,1": "cciss_sas_hdd.json", "cciss,2": "cciss_expander.json"}
	s := NewScanner()
	s.sysRoot = fakeSys(t)
	s.lookPath = func(string) (string, error) { return "/usr/sbin/smartctl", nil }
	s.run = func(_ context.Context, args ...string) ([]byte, error) {
		if args[0] == "--scan-open" {
			return []byte(`{"devices":[]}`), nil
		}
		typ, dev := args[len(args)-2], args[len(args)-1]
		probes = append(probes, args[0]+" "+typ+" "+dev)
		if name, ok := byBay[typ]; ok {
			return fixture(t, name), nil
		}
		return fixture(t, "cciss_empty.json"), nil
	}
	snap := s.Get(context.Background(), time.Unix(1_789_000_000, 0))
	if !snap.Available || len(snap.Disks) != 2 {
		t.Fatalf("snapshot %+v", snap)
	}
	if snap.Disks[0].Dev != "/dev/sda:cciss,0" || snap.Disks[1].Dev != "/dev/sda:cciss,1" {
		t.Errorf("devs %q %q", snap.Disks[0].Dev, snap.Disks[1].Dev)
	}
	if snap.Disks[0].Protocol != "ata" || snap.Disks[0].Serial == "" || snap.Disks[1].Protocol != "scsi" || snap.Disks[1].Serial == "" {
		t.Errorf("disks %+v", snap.Disks)
	}
	for _, p := range probes {
		if strings.HasSuffix(p, "/dev/sdb") {
			t.Errorf("second logical volume of the same controller probed: %s", p)
		}
	}
	// 0,1 answer, 2 is the expander, 3 empty → two misses in a row end the controller.
	if want := "-i cciss,3 /dev/sda"; !strings.Contains(strings.Join(probes, "|"), want) || strings.Contains(strings.Join(probes, "|"), "cciss,4") {
		t.Errorf("probes %v", probes)
	}
}

func TestCcissNothingWithoutSmartArray(t *testing.T) {
	s := NewScanner()
	s.sysRoot = t.TempDir()
	if got := s.ccissDevices(context.Background(), func(context.Context, ...string) ([]byte, error) {
		t.Fatal("no controller, no probe")
		return nil, nil
	}); len(got) != 0 {
		t.Errorf("devices %v", got)
	}
}

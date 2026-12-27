package smart

import (
	"context"
	"encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name)) // #nosec G304 -- fixed test fixtures
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func parse(t *testing.T, name string, dev Device) Disk {
	t.Helper()
	d, res, err := ParseDevice(fixture(t, name), dev)
	if err != nil || res != OK {
		t.Fatalf("%s: res %v err %v", name, res, err)
	}
	return d
}

func i64(p *int64) int64 {
	if p == nil {
		return -1
	}
	return *p
}

func f64(p *float64) float64 {
	if p == nil {
		return -1
	}
	return *p
}

func TestParseScan(t *testing.T) {
	devs, err := ParseScan(fixture(t, "scan.json"))
	if err != nil {
		t.Fatal(err)
	}
	want := []Device{
		{"/dev/sda", "sat", "ata"}, {"/dev/sdb", "sat", "ata"}, {"/dev/sdc", "scsi", "scsi"},
		{"/dev/nvme0", "nvme", "nvme"}, {"/dev/bus/0", "megaraid,0", "scsi"},
	}
	if len(devs) != len(want) {
		t.Fatalf("devices %+v", devs)
	}
	for i := range want {
		if devs[i] != want[i] {
			t.Errorf("device %d: %+v, want %+v", i, devs[i], want[i])
		}
	}
	if _, err := ParseScan([]byte("not json")); err == nil {
		t.Error("garbage must fail")
	}
}

func TestParseATASSD(t *testing.T) {
	d := parse(t, "ata_ssd.json", Device{"/dev/sda", "sat", "ata"})
	if d.ID != "wwn-0x5002538e66af52a3" || d.WWN != "0x5002538e66af52a3" {
		t.Errorf("identity %q / %q", d.ID, d.WWN)
	}
	if d.Protocol != "ata" || d.Kind != "ssd" || d.Model != "Samsung SSD 870 EVO 1TB" || d.Serial != "S6PTNM0T123456X" || d.Firmware != "SVT02B6Q" {
		t.Errorf("identity fields %+v", d)
	}
	if d.CapacityBytes != 1000204886016 || d.RPM != nil {
		t.Errorf("capacity %d rpm %v", d.CapacityBytes, d.RPM)
	}
	if d.SmartPassed == nil || !*d.SmartPassed || f64(d.TempC) != 34 || i64(d.PowerOnH) != 13020 || i64(d.PowerCycles) != 41 {
		t.Errorf("health %+v", d)
	}
	// Wear_Leveling_Count normalized 93 → 7 % used.
	if f64(d.WearPct) != 7 {
		t.Errorf("wear %v", f64(d.WearPct))
	}
	if i64(d.Reallocated) != 2 || i64(d.Pending) != -1 || i64(d.Uncorrectable) != -1 || d.MediaErrors != nil {
		t.Errorf("counters %d %d %d", i64(d.Reallocated), i64(d.Pending), i64(d.Uncorrectable))
	}
	if i64(d.WrittenBytes) != 98765432100*512 {
		t.Errorf("written %d", i64(d.WrittenBytes))
	}
}

func TestParseATAHDD(t *testing.T) {
	d := parse(t, "ata_hdd.json", Device{"/dev/sdb", "sat", "ata"})
	if d.Kind != "hdd" || i64(d.RPM) != 7200 || d.Model != "WDC WUH721818ALE6L4" {
		t.Errorf("kind %q rpm %d model %q", d.Kind, i64(d.RPM), d.Model)
	}
	if i64(d.Reallocated) != 8 || i64(d.Pending) != 1 || i64(d.Uncorrectable) != 0 {
		t.Errorf("counters %d %d %d", i64(d.Reallocated), i64(d.Pending), i64(d.Uncorrectable))
	}
	if d.WearPct != nil {
		t.Errorf("an HDD has no wear: %v", *d.WearPct)
	}
	// Device statistics win over attribute 241.
	if i64(d.WrittenBytes) != 61234567890*512 || i64(d.ReadBytes) != 123456789012*512 {
		t.Errorf("written %d read %d", i64(d.WrittenBytes), i64(d.ReadBytes))
	}
	if f64(d.TempC) != 38 || i64(d.PowerOnH) != 31507 {
		t.Errorf("temp %v hours %d", f64(d.TempC), i64(d.PowerOnH))
	}
}

func TestParseNVMe(t *testing.T) {
	d := parse(t, "nvme.json", Device{"/dev/nvme0", "nvme", "nvme"})
	if d.Protocol != "nvme" || d.Kind != "nvme" || d.WWN != "" || d.ID != "SAMSUNG_MZQL23T8HCLS-00A07_S64HNE0R123456" {
		t.Errorf("identity %+v", d)
	}
	if f64(d.WearPct) != 3 || i64(d.MediaErrors) != 0 || i64(d.CritWarning) != 0 || f64(d.SparePct) != 100 || f64(d.SpareThresh) != 10 {
		t.Errorf("health %+v", d)
	}
	if i64(d.WrittenBytes) != 987654321*512000 || i64(d.ReadBytes) != 1234567890*512000 {
		t.Errorf("units %d %d", i64(d.WrittenBytes), i64(d.ReadBytes))
	}
	if f64(d.TempC) != 41 || i64(d.PowerOnH) != 20123 || i64(d.PowerCycles) != 33 || d.CapacityBytes != 3840755982336 {
		t.Errorf("misc %+v", d)
	}
}

func TestParseSCSI(t *testing.T) {
	d := parse(t, "scsi.json", Device{"/dev/sdc", "scsi", "scsi"})
	if d.Protocol != "scsi" || d.Kind != "hdd" || d.Model != "SEAGATE ST4000NM0023" || d.Firmware != "GS0F" {
		t.Errorf("identity %+v", d)
	}
	if d.ID != "wwn-0x5000c500a1b2c3d4" {
		t.Errorf("id %q", d.ID)
	}
	if i64(d.Reallocated) != 3 || i64(d.Uncorrectable) != 1 || i64(d.PowerCycles) != 64 || i64(d.PowerOnH) != 52341 {
		t.Errorf("counters %+v", d)
	}
	if i64(d.WrittenBytes) != 123456789000000 {
		t.Errorf("written %d", i64(d.WrittenBytes))
	}
}

func TestParseSkipsAndStandby(t *testing.T) {
	if _, res, err := ParseDevice(fixture(t, "qemu.json"), Device{"/dev/sda", "scsi", "scsi"}); err != nil || res != Skip {
		t.Errorf("qemu: res %v err %v", res, err)
	}
	if _, res, err := ParseDevice(fixture(t, "standby.json"), Device{"/dev/sdb", "sat", "ata"}); err != nil || res != Standby {
		t.Errorf("standby: res %v err %v", res, err)
	}
	if _, _, err := ParseDevice([]byte(""), Device{"/dev/sdz", "sat", "ata"}); err == nil {
		t.Error("empty output must fail")
	}
}

// fakeRunner answers smartctl calls from the fixtures.
func fakeRunner(t *testing.T, files map[string]string, calls *int) Runner {
	return func(_ context.Context, args ...string) ([]byte, error) {
		*calls++
		if args[0] == "--scan-open" {
			return fixture(t, "scan.json"), nil
		}
		name, ok := files[args[len(args)-1]]
		if !ok {
			return nil, errors.New("no such device")
		}
		return fixture(t, name), nil
	}
}

func TestScannerCachesAndTracksRising(t *testing.T) {
	files := map[string]string{"/dev/sda": "ata_ssd.json", "/dev/sdb": "ata_hdd.json", "/dev/sdc": "scsi.json", "/dev/nvme0": "nvme.json"}
	calls := 0
	state := filepath.Join(t.TempDir(), "smart.json")
	s := NewScanner()
	s.run = fakeRunner(t, files, &calls)
	s.lookPath = func(string) (string, error) { return "/usr/sbin/smartctl", nil }
	s.SetStatePath(state)

	now := time.Unix(1_789_000_000, 0)
	snap := s.Get(context.Background(), now)
	if !snap.Available || len(snap.Disks) != 4 {
		t.Fatalf("snapshot %+v", snap)
	}
	for _, d := range snap.Disks {
		if d.RisingAt != 0 {
			t.Errorf("first scan cannot know a rise: %s", d.ID)
		}
	}
	before := calls
	if s.Get(context.Background(), now.Add(30*time.Minute)) != snap || calls != before {
		t.Error("second Get within the TTL must not rescan")
	}

	// The HDD reallocates another sector; the SSD sleeps.
	b := fixture(t, "ata_hdd.json")
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	raw["ata_smart_attributes"].(map[string]any)["table"].([]any)[1].(map[string]any)["raw"] = map[string]any{"value": 9, "string": "9"}
	worse, _ := json.Marshal(raw)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "worse.json"), worse, 0o600); err != nil {
		t.Fatal(err)
	}
	s.run = func(ctx context.Context, args ...string) ([]byte, error) {
		switch args[len(args)-1] {
		case "/dev/sdb":
			return worse, nil
		case "/dev/sda":
			return fixture(t, "standby.json"), nil
		}
		return fakeRunner(t, files, &calls)(ctx, args...)
	}
	// A restarted agent: new scanner, same state file.
	s2 := NewScanner()
	s2.run, s2.lookPath = s.run, s.lookPath
	s2.SetStatePath(state)
	s2.snap = snap // standby falls back to the previous values
	later := now.Add(2 * time.Hour)
	snap2 := s2.Get(context.Background(), later)
	byID := map[string]Disk{}
	for _, d := range snap2.Disks {
		byID[d.ID] = d
	}
	hdd := byID["wwn-0x5000cca9b63fe24e"]
	if hdd.RisingAt != later.UnixMilli() {
		t.Errorf("hdd rising_at %d (disks %+v)", hdd.RisingAt, byID)
	}
	ssd, ok := byID["wwn-0x5002538e66af52a3"]
	if !ok || !ssd.Standby || f64(ssd.TempC) != 34 {
		t.Errorf("standby ssd %+v", ssd)
	}
	if byID["wwn-0x5000c500a1b2c3d4"].RisingAt != 0 {
		t.Error("unchanged counters must not rise")
	}
}

func TestScannerWithoutSmartctl(t *testing.T) {
	s := NewScanner()
	s.lookPath = func(string) (string, error) { return "", errors.New("not found") }
	now := time.Now()
	snap := s.Get(context.Background(), now)
	if snap.Available || snap.Reason == "" || snap.Disks == nil {
		t.Fatalf("snapshot %+v", snap)
	}
	data, err := json.Marshal(snap)
	if err != nil || string(data) != `{"available":false,"reason":"smartctl not installed (package smartmontools)","disks":[]}` {
		t.Errorf("wire %s %v", data, err)
	}
	// Retried after a few minutes, not after the full hour.
	_, gen := s.Last()
	s.Get(context.Background(), now.Add(6*time.Minute))
	if _, g := s.Last(); g == gen {
		t.Error("a missing smartctl must be looked for again soon")
	}
}

// TestMegaRAIDStandbyKeepsDisksApart: behind a MegaRAID/PERC controller every disk is `/dev/bus/0`, only the type
// (`megaraid,N`) differs. A sleeping disk 0 must keep ITS last reading — not take over disk 1's — and disk 1 must not
// vanish (P615). Not run against a compiler when written: untested.
func TestMegaRAIDStandbyKeepsDisksApart(t *testing.T) {
	scan := []byte(`{"devices":[
		{"name":"/dev/bus/0","info_name":"/dev/bus/0 [megaraid_disk_00]","type":"megaraid,0","protocol":"ATA"},
		{"name":"/dev/bus/0","info_name":"/dev/bus/0 [megaraid_disk_01]","type":"megaraid,1","protocol":"ATA"}]}`)
	files := map[string]string{"megaraid,0": "ata_hdd.json", "megaraid,1": "ata_ssd.json"}
	runner := func(_ context.Context, args ...string) ([]byte, error) {
		if args[0] == "--scan-open" {
			return scan, nil
		}
		return fixture(t, files[args[len(args)-2]]), nil // ... "-d", <type>, <name>
	}
	s := NewScanner()
	s.run = runner
	s.lookPath = func(string) (string, error) { return "/usr/sbin/smartctl", nil }
	now := time.Unix(1_789_000_000, 0)
	snap := s.Get(context.Background(), now)
	if !snap.Available || len(snap.Disks) != 2 {
		t.Fatalf("first scan: %+v", snap)
	}

	files["megaraid,0"] = "standby.json" // disk 0 goes to sleep
	snap2 := s.Get(context.Background(), now.Add(2*time.Hour))
	if len(snap2.Disks) != 2 {
		t.Fatalf("second scan lost or duplicated a disk: %+v", snap2.Disks)
	}
	byID := map[string]Disk{}
	for _, d := range snap2.Disks {
		byID[d.ID] = d
	}
	hdd, ssd := byID["wwn-0x5000cca9b63fe24e"], byID["wwn-0x5002538e66af52a3"]
	if !hdd.Standby || ssd.Standby || ssd.ID == "" {
		t.Errorf("standby went to the wrong disk: hdd %+v ssd %+v", hdd, ssd)
	}
}

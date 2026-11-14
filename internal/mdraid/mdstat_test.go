package mdraid

import (
	"os"
	"path/filepath"
	"testing"
)

func load(t *testing.T, name string) []Array {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name)) // #nosec G304 -- fixed test fixtures
	if err != nil {
		t.Fatal(err)
	}
	return Parse(b)
}

func byName(t *testing.T, as []Array, name string) Array {
	t.Helper()
	for _, a := range as {
		if a.Name == name {
			return a
		}
	}
	t.Fatalf("no array %s in %+v", name, as)
	return Array{}
}

func TestParseClean(t *testing.T) {
	as := load(t, "clean.txt")
	if len(as) != 3 {
		t.Fatalf("%d arrays: %+v", len(as), as)
	}
	a := byName(t, as, "md2")
	if a.Level != "raid1" || a.Total != 2 || a.Active != 2 || a.Map != "[UU]" || a.Degraded() != 0 || a.Failed() != 0 || a.Sync != SyncNone {
		t.Errorf("md2 %+v", a)
	}
	if len(a.Members) != 2 || a.Members[0].Name != "nvme1n1p3" || a.Members[1].Name != "nvme0n1p3" {
		t.Errorf("members %+v", a.Members)
	}
}

func TestParseDegraded(t *testing.T) {
	as := load(t, "degraded.txt")
	r5 := byName(t, as, "md127")
	if r5.Level != "raid5" || r5.Total != 4 || r5.Active != 3 || r5.Degraded() != 1 || r5.Failed() != 1 || r5.Map != "[UUU_]" {
		t.Errorf("md127 %+v", r5)
	}
	if !r5.Members[0].Failed || r5.Members[0].Name != "sdd1" {
		t.Errorf("failed member %+v", r5.Members)
	}
	r1 := byName(t, as, "md0")
	if r1.Degraded() != 1 || r1.Failed() != 1 || r1.Members[1].Name != "sda2" || !r1.Members[1].Failed {
		t.Errorf("md0 %+v", r1)
	}
}

func TestParseSyncAndOddArrays(t *testing.T) {
	as := load(t, "resync.txt")
	if len(as) != 7 {
		t.Fatalf("%d arrays", len(as))
	}
	if a := byName(t, as, "md3"); a.Level != "raid10" || a.Sync != SyncCheck || a.Pct != 22.4 || a.FinishMin != 286.9 || a.Degraded() != 0 {
		t.Errorf("md3 %+v", a)
	}
	if a := byName(t, as, "md2"); a.Sync != SyncResync || a.Pct != 8.9 || a.FinishMin != 148.3 {
		t.Errorf("md2 %+v", a)
	}
	if a := byName(t, as, "md1"); a.Sync != SyncRecovery || a.Pct != 51 || a.Degraded() != 1 || a.Failed() != 0 {
		t.Errorf("md1 %+v", a)
	}
	if a := byName(t, as, "md0"); a.Sync != SyncResync || !a.Pending || a.Pct != 0 {
		t.Errorf("md0 %+v", a)
	}
	// raid0 prints no slots: nothing to be degraded.
	if a := byName(t, as, "md4"); a.Level != "raid0" || a.Total != 0 || a.Degraded() != 0 || len(a.Members) != 2 {
		t.Errorf("md4 %+v", a)
	}
	if a := byName(t, as, "md5"); !a.ReadOnly || a.Level != "raid1" || a.Spares() != 1 || len(a.Members) != 3 {
		t.Errorf("md5 %+v", a)
	}
	if a := byName(t, as, "md127"); !a.Inactive || a.Level != "" || len(a.Members) != 2 {
		t.Errorf("md127 %+v", a)
	}
	if SyncName(SyncRecovery) != "recovery" || SyncName(SyncNone) != "" {
		t.Error("SyncName")
	}
}

func TestParseGarbage(t *testing.T) {
	if as := Parse([]byte("Personalities : \nunused devices: <none>\n")); len(as) != 0 {
		t.Errorf("%+v", as)
	}
	if as := Parse([]byte("md0 : active raid1 sdb1[1] \x00junk sda1[0]\n   [2/2] [UU]\n")); len(as) != 1 || as[0].Total != 2 {
		t.Errorf("%+v", as)
	}
}

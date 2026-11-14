//go:build linux

package kernlog

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// A /sys/block as on a Proxmox node: SATA disks behind ata ports, NVMe,
// device-mapper and loop devices that are no disk of their own.
func sysFixture(t *testing.T) string {
	root := t.TempDir()
	block := filepath.Join(root, "sys", "block")
	if err := os.MkdirAll(block, 0o750); err != nil {
		t.Fatal(err)
	}
	links := map[string]string{
		"sda":     "../devices/pci0000:00/0000:00:17.0/ata1/host0/target0:0:0/0:0:0:0/block/sda",
		"sdb":     "../devices/pci0000:00/0000:00:17.0/ata3/host2/target2:0:0/2:0:0:0/block/sdb",
		"nvme0n1": "../devices/pci0000:00/0000:00:1d.0/0000:3d:00.0/nvme/nvme0/nvme0n1",
		"dm-0":    "../devices/virtual/block/dm-0",
		"loop0":   "../devices/virtual/block/loop0",
		"md0":     "../devices/virtual/block/md0",
	}
	for name, target := range links {
		if err := os.Symlink(target, filepath.Join(block, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(root, "proc"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "proc", "stat"), []byte("cpu  1 2 3\nintr 5\nctxt 9\nbtime 1794600000\nprocesses 77\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestKmsgSysfs(t *testing.T) {
	k := &Kmsg{SysRoot: sysFixture(t)}
	disks := k.Disks()
	slices.Sort(disks)
	if !slices.Equal(disks, []string{"nvme0", "sda", "sdb"}) {
		t.Errorf("disks %v", disks)
	}
	if got := k.ataAlias("ata3"); got != "sdb" {
		t.Errorf("ata3 → %q", got)
	}
	if got := k.ataAlias("ata9"); got != "" {
		t.Errorf("ata9 → %q", got)
	}
	if b := k.Tracker().boot; !b.Equal(time.Unix(1794600000, 0)) {
		t.Errorf("boot %v", b)
	}
}

func TestKmsgOpenFails(t *testing.T) {
	k := &Kmsg{Path: filepath.Join(t.TempDir(), "missing"), SysRoot: sysFixture(t)}
	if err := k.Poll(); err == nil || k.Err() == nil {
		t.Error("missing log did not fail")
	}
}

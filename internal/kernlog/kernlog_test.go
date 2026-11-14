package kernlog

import (
	"fmt"
	"testing"
	"time"
)

// Lines as real kernels print them (5.10 Debian 11, 6.1 Debian 12, 6.8
// Proxmox 8, 4.19 Debian 10, 3.10 CentOS 7).
func TestClassifyRealLines(t *testing.T) {
	cases := []struct {
		msg  string
		dev  string
		kind Kind
		ok   bool
	}{
		{"I/O error, dev sda, sector 1953523584 op 0x0:(READ) flags 0x80700 phys_seg 1 prio class 2", "sda", KindIO, true},
		{"blk_update_request: I/O error, dev sdb, sector 0 op 0x1:(WRITE) flags 0x800 phys_seg 0 prio class 0", "sdb", KindIO, true},
		{"print_req_error: I/O error, dev sdc, sector 2048", "sdc", KindIO, true},
		{"end_request: I/O error, dev sdd, sector 976773120", "sdd", KindIO, true},
		{"critical medium error, dev sdb, sector 3907029100 op 0x0:(READ) flags 0x0 phys_seg 1 prio class 0", "sdb", KindMedium, true},
		{"blk_update_request: critical medium error, dev sde, sector 12345 op 0x0:(READ) flags 0x0 phys_seg 1 prio class 0", "sde", KindMedium, true},
		{"critical target error, dev sdf, sector 0 op 0x3:(DISCARD) flags 0x800 phys_seg 1 prio class 2", "sdf", KindIO, true},
		{"I/O error, dev nvme0n1, sector 1000215040 op 0x1:(WRITE) flags 0x8800 phys_seg 4 prio class 2", "nvme0", KindIO, true},
		{"critical medium error, dev nvme1n1, sector 4096 op 0x0:(READ) flags 0x80700 phys_seg 4 prio class 2", "nvme1", KindMedium, true},
		{"Buffer I/O error on dev sda1, logical block 0, async page read", "sda", KindIO, true},
		{"Buffer I/O error on device sdb2, logical block 1234", "sdb", KindIO, true},
		{"Buffer I/O error on dev dm-0, logical block 524272, lost async page write", "", 0, false},
		{"I/O error, dev loop3, sector 0 op 0x0:(READ) flags 0x80700 phys_seg 1 prio class 2", "", 0, false},
		{"I/O error, dev sr0, sector 0 op 0x0:(READ) flags 0x80700 phys_seg 1 prio class 2", "", 0, false},
		{"I/O error, dev vda, sector 81920 op 0x1:(WRITE) flags 0x800 phys_seg 1 prio class 2", "vda", KindIO, true},
		{"I/O error, dev mmcblk0, sector 2048 op 0x0:(READ) flags 0x80700 phys_seg 1 prio class 0", "mmcblk0", KindIO, true},
		{"nvme nvme0: I/O 123 QID 4 timeout, aborting", "nvme0", KindReset, true},
		{"nvme nvme1: I/O 7 QID 0 timeout, reset controller", "nvme1", KindReset, true},
		{"nvme nvme0: I/O tag 595 (b253) opcode 0x2 (Read) QID 3 timeout, aborting req_op:READ(0) size:131072", "nvme0", KindReset, true},
		{"nvme nvme0: controller is down; will reset: CSTS=0xffffffff, PCI_STATUS=0x10", "nvme0", KindReset, true},
		{"nvme nvme2: Removing after probe failure status: -19", "nvme2", KindReset, true},
		{"nvme nvme0: Abort status: 0x0", "", 0, false},
		{"nvme nvme0: 16/0/0 default/read/poll queues", "", 0, false},
		{"ata3: hard resetting link", "ata3", KindReset, true},
		{"ata3.00: failed command: READ FPDMA QUEUED", "", 0, false},
		{"ata1: SATA link up 6.0 Gbps (SStatus 133 SControl 300)", "", 0, false},
		{"sd 2:0:0:0: [sdc] tag#5 Add. Sense: Unrecovered read error - auto reallocate failed", "", 0, false},
		{"EXT4-fs (sda1): mounted filesystem with ordered data mode. Quota mode: none.", "", 0, false},
		{"md/raid1:md0: Disk failure on sdb1, disabling device.", "", 0, false},
	}
	for _, c := range cases {
		ev, ok := Classify(c.msg)
		if ok != c.ok || (ok && (ev.Device != c.dev || ev.Kind != c.kind)) {
			t.Errorf("%q → %+v %v, want %s/%d %v", c.msg, ev, ok, c.dev, c.kind, c.ok)
		}
	}
}

func TestDisk(t *testing.T) {
	for in, want := range map[string]string{
		"sda": "sda", "sdab3": "sdab", "nvme0n1p2": "nvme0", "nvme3c1n1": "nvme3", "nvme0": "nvme0",
		"vdb1": "vdb", "xvda": "xvda", "mmcblk1p2": "mmcblk1", "cciss!c0d0": "",
		"dm-3": "", "md0": "", "loop0": "", "zram0": "", "nbd1": "", "rbd0": "",
	} {
		got, ok := Disk(in)
		if got != want || ok != (want != "") {
			t.Errorf("Disk(%q) = %q %v, want %q", in, got, ok, want)
		}
	}
}

func TestParseRecord(t *testing.T) {
	r, ok := ParseRecord([]byte("3,4711,123456789,-,caller=T1234;I/O error, dev sda, sector 8 op 0x0:(READ)\n SUBSYSTEM=block\n DEVICE=b8:0\n"))
	if !ok || r.Seq != 4711 || r.Mono != 123456789*time.Microsecond || r.Msg != "I/O error, dev sda, sector 8 op 0x0:(READ)" {
		t.Errorf("%+v %v", r, ok)
	}
	for _, bad := range []string{"no header", "3,x,1;msg", "3,1;msg", "3,1,-5,-;msg"} {
		if _, ok := ParseRecord([]byte(bad)); ok {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestTrackerCountsWindowsAndDedups(t *testing.T) {
	boot := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	now := boot.Add(10 * 24 * time.Hour)
	tr := NewTracker(boot)
	tr.Alias = func(p string) string {
		if p == "ata3" {
			return "sdc"
		}
		return ""
	}
	seq := uint64(0)
	add := func(ago time.Duration, msg string) {
		seq++
		tr.Add(Record{Seq: seq, Mono: now.Add(-ago).Sub(boot), Msg: msg})
	}
	// Three days ago: an old error, outside the window.
	add(72*time.Hour, "I/O error, dev sda, sector 8 op 0x0:(READ) flags 0x0 phys_seg 1 prio class 0")
	// An hour ago: a medium error, the filesystem's echo of it (not counted
	// twice), then a second buffer error much later (counted).
	add(time.Hour, "critical medium error, dev sda, sector 16 op 0x0:(READ) flags 0x0 phys_seg 1 prio class 0")
	add(time.Hour-time.Second, "Buffer I/O error on dev sda1, logical block 2, async page read")
	add(30*time.Minute, "Buffer I/O error on dev sda1, logical block 9, async page read")
	add(10*time.Minute, "nvme nvme0: I/O 12 QID 3 timeout, aborting")
	add(5*time.Minute, "ata3: hard resetting link")
	add(4*time.Minute, "ata7: hard resetting link")
	add(time.Minute, "systemd[1]: Started Session 4 of user root.")

	// The same records again (reopened log) count nothing.
	seq = 0
	add(time.Hour, "critical medium error, dev sda, sector 16 op 0x0:(READ) flags 0x0 phys_seg 1 prio class 0")

	st := tr.Stats(now)
	if s := st["sda"]; s.Boot != 3 || s.IO != 1 || s.Medium != 1 || s.Reset != 0 || !s.Last.Equal(now.Add(-30*time.Minute)) {
		t.Errorf("sda %+v", s)
	}
	if s := st["nvme0"]; s.Boot != 1 || s.Reset != 1 {
		t.Errorf("nvme0 %+v", s)
	}
	if s := st["sdc"]; s.Reset != 1 {
		t.Errorf("ata3 → sdc %+v", st)
	}
	if s := st["ata7"]; s.Reset != 1 {
		t.Errorf("unmapped ata port keeps its name %+v", st)
	}
	if len(st) != 4 {
		t.Errorf("%d disks: %+v", len(st), st)
	}
	// A day later the window is empty, the boot count stays.
	if s := tr.Stats(now.Add(25 * time.Hour))["sda"]; s.Boot != 3 || s.IO+s.Medium+s.Reset != 0 {
		t.Errorf("after a day %+v", s)
	}
}

func TestTrackerBounds(t *testing.T) {
	tr := NewTracker(time.Unix(0, 0))
	for i := range maxRecent + 10 {
		tr.Add(Record{Seq: uint64(i + 1), Mono: time.Duration(i) * time.Second, Msg: "I/O error, dev sda, sector 1"})
	}
	for i := range maxDevices + 5 {
		tr.Add(Record{Seq: uint64(maxRecent + 100 + i), Mono: time.Hour, Msg: fmt.Sprintf("I/O error, dev vd%c%c, sector 1", 'a'+i/26, 'a'+i%26)})
	}
	st := tr.Stats(time.Unix(0, 0).Add(2 * time.Hour))
	if s := st["sda"]; s.Boot != maxRecent+10 || s.IO != maxRecent {
		t.Errorf("sda %+v", s)
	}
	if len(st) != maxDevices {
		t.Errorf("%d devices", len(st))
	}
}

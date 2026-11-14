// Package kernlog counts disk errors the kernel logs: failed block requests
// ("I/O error, dev sda, sector …", "critical medium error, dev …"), buffer
// I/O errors of filesystems, NVMe command timeouts and controller resets,
// and ATA link resets — per whole disk (sda1 → sda, nvme0n1p2 → nvme0, the
// names smartctl uses). The values are raw counts; the gateway judges them
// (shared/src/hostChecks → ioerrors).
//
// The block layer prints its lines rate-limited, so the counts are a lower
// bound: they say "this disk had errors", not how many requests failed.
package kernlog

import (
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Kind of an error line.
type Kind int

const (
	// KindIO is a failed block request or a buffer I/O error.
	KindIO Kind = iota
	// KindMedium is an unreadable sector the drive itself reported.
	KindMedium
	// KindReset is a command timeout, controller or link reset.
	KindReset
)

// Event is one counted kernel line.
type Event struct {
	Device string // whole disk: sda, nvme0, vda, mmcblk0, or ata3 before Alias
	Kind   Kind
	// buffer: a "Buffer I/O error" line, which usually follows the block
	// layer's own line for the same failure (counted once, see Tracker.Add).
	buffer bool
}

var (
	// block/blk-core.c blk_errors[].name + " error, dev %s, sector %llu" —
	// older kernels prefix "end_request: ", "blk_update_request: " or
	// "print_req_error: ", which the unanchored match ignores.
	blockRE  = regexp.MustCompile(`\b(I/O|critical medium|critical target|critical nexus|critical space allocation|recoverable transport|timeout) error, dev ([A-Za-z0-9!]+), sector\b`)
	bufferRE = regexp.MustCompile(`\bBuffer I/O error on dev(?:ice)? ([A-Za-z0-9!]+),`)
	// drivers/nvme/host/pci.c: "I/O 123 QID 4 timeout, aborting" / "…, reset
	// controller", newer "I/O tag 123 (a07b) opcode 0x2 (Read) QID 4 timeout";
	// core.c "controller is down; will reset", "Removing after probe failure".
	nvmeRE = regexp.MustCompile(`^nvme (nvme\d+): (?:.*\bQID \d+ timeout\b|controller is down; will reset|Removing after probe failure|Device not ready; aborting reset)`)
	// libata: "ata3: hard resetting link" (also "ata3.00: …" lines, which
	// the link reset follows — counted once through this one).
	ataRE = regexp.MustCompile(`^(ata\d+)(?:\.\d+)?: hard resetting link\b`)

	sdRE    = regexp.MustCompile(`^((?:sd|hd|vd|xvd)[a-z]+)\d*$`)
	nvmeDev = regexp.MustCompile(`^(nvme\d+)(?:c\d+)?(?:n\d+)?(?:p\d+)?$`)
	mmcRE   = regexp.MustCompile(`^(mmcblk\d+)(?:p\d+)?$`)
)

// Disk maps a kernel device name to its whole disk. Mapped devices (dm-*),
// md arrays, loop, optical and network block devices are no disk of their
// own: their errors show up on the disk underneath (or in mdraid).
func Disk(name string) (string, bool) {
	name = strings.ReplaceAll(name, "!", "/")
	for _, re := range []*regexp.Regexp{sdRE, nvmeDev, mmcRE} {
		if m := re.FindStringSubmatch(name); m != nil {
			return m[1], true
		}
	}
	return "", false
}

// Classify reads one kernel message (without the /dev/kmsg header or the
// dmesg time stamp).
func Classify(msg string) (Event, bool) {
	if m := blockRE.FindStringSubmatch(msg); m != nil {
		d, ok := Disk(m[2])
		if !ok {
			return Event{}, false
		}
		k := KindIO
		if m[1] == "critical medium" {
			k = KindMedium
		}
		return Event{Device: d, Kind: k}, true
	}
	if m := bufferRE.FindStringSubmatch(msg); m != nil {
		d, ok := Disk(m[1])
		if !ok {
			return Event{}, false
		}
		return Event{Device: d, Kind: KindIO, buffer: true}, true
	}
	if m := nvmeRE.FindStringSubmatch(msg); m != nil {
		return Event{Device: m[1], Kind: KindReset}, true
	}
	if m := ataRE.FindStringSubmatch(msg); m != nil {
		return Event{Device: m[1], Kind: KindReset}, true
	}
	return Event{}, false
}

// Record is one /dev/kmsg record.
type Record struct {
	Seq  uint64
	Mono time.Duration // since boot
	Msg  string
}

// ParseRecord reads "<prio>,<seq>,<usec>,<flags>[,…];<message>\n[ KEY=V\n…]".
func ParseRecord(b []byte) (Record, bool) {
	s := string(b)
	semi := strings.IndexByte(s, ';')
	if semi < 0 {
		return Record{}, false
	}
	head := strings.Split(s[:semi], ",")
	if len(head) < 3 {
		return Record{}, false
	}
	seq, err1 := strconv.ParseUint(head[1], 10, 64)
	usec, err2 := strconv.ParseInt(head[2], 10, 64)
	if err1 != nil || err2 != nil || usec < 0 {
		return Record{}, false
	}
	msg := s[semi+1:]
	if nl := strings.IndexByte(msg, '\n'); nl >= 0 {
		msg = msg[:nl]
	}
	return Record{Seq: seq, Mono: time.Duration(usec) * time.Microsecond, Msg: msg}, true
}

// Window is the span the "recent" counts cover.
const Window = 24 * time.Hour

const (
	maxRecent  = 4096 // per disk; a disk that fails harder than this is crit anyway
	maxDevices = 256
	// bufferDedup: a buffer I/O error this close after a block-layer error
	// of the same disk is the same failure seen by the filesystem.
	bufferDedup = 2 * time.Second
)

// Stats of one disk.
type Stats struct {
	Boot   int // all kinds since boot (as far as the log reaches)
	IO     int // within Window
	Medium int
	Reset  int
	Last   time.Time // newest error; zero if none
}

type stamp struct {
	at   time.Time
	kind Kind
}

type devState struct {
	boot     int
	recent   []stamp
	last     time.Time
	lastBlk  time.Time
	hasBlock bool
}

// Tracker counts events per disk. Records come in sequence order; a record
// seen before (same or lower sequence number) is skipped, so re-reading the
// log after a reopen does not count twice. Safe for concurrent use.
type Tracker struct {
	mu   sync.Mutex
	boot time.Time // wall time of boot; record time = boot + Mono
	// Alias maps ataN to its disk (sysfs); nil or "" keeps the ata name.
	Alias   func(string) string
	lastSeq uint64
	seen    bool
	devs    map[string]*devState
}

// NewTracker starts counting for a system booted at boot.
func NewTracker(boot time.Time) *Tracker {
	return &Tracker{boot: boot, devs: map[string]*devState{}}
}

// Add counts one record.
func (t *Tracker) Add(r Record) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.seen && r.Seq <= t.lastSeq {
		return
	}
	t.seen, t.lastSeq = true, r.Seq
	ev, ok := Classify(r.Msg)
	if !ok {
		return
	}
	if strings.HasPrefix(ev.Device, "ata") && t.Alias != nil {
		if d := t.Alias(ev.Device); d != "" {
			ev.Device = d
		}
	}
	at := t.boot.Add(r.Mono)
	d := t.devs[ev.Device]
	if d == nil {
		if len(t.devs) >= maxDevices {
			return
		}
		d = &devState{}
		t.devs[ev.Device] = d
	}
	if ev.buffer {
		if d.hasBlock && at.Sub(d.lastBlk) >= 0 && at.Sub(d.lastBlk) <= bufferDedup {
			return
		}
	} else if ev.Kind != KindReset {
		d.lastBlk, d.hasBlock = at, true
	}
	d.boot++
	if at.After(d.last) {
		d.last = at
	}
	d.recent = append(d.recent, stamp{at: at, kind: ev.Kind})
	if len(d.recent) > maxRecent {
		d.recent = d.recent[len(d.recent)-maxRecent:]
	}
}

// Stats returns the counts per disk at now; old stamps are dropped.
func (t *Tracker) Stats(now time.Time) map[string]Stats {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make(map[string]Stats, len(t.devs))
	from := now.Add(-Window)
	for name, d := range t.devs {
		keep := d.recent[:0]
		s := Stats{Boot: d.boot, Last: d.last}
		for _, st := range d.recent {
			if st.at.Before(from) {
				continue
			}
			keep = append(keep, st)
			switch st.kind {
			case KindMedium:
				s.Medium++
			case KindReset:
				s.Reset++
			default:
				s.IO++
			}
		}
		d.recent = keep
		out[name] = s
	}
	return out
}

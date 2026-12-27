package smart

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// MaxDisks bounds one inventory; a host with more is a storage shelf that
// wants its own answer, not a bigger frame.
const MaxDisks = 256

const (
	// DefaultTTL: SMART values move slowly, and every smartctl call costs a
	// command round trip to each disk.
	DefaultTTL     = time.Hour
	deviceTimeout  = 30 * time.Second
	scanTimeout    = 3 * time.Minute
	retryAfterFail = 5 * time.Minute
)

// Snapshot is the `disks` inventory: what the last scan found.
type Snapshot struct {
	// Available is false when smartctl is missing or cannot list devices —
	// the portal shows "not available" with Reason instead of "no disks".
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitzero"`
	Disks     []Disk `json:"disks"`
}

// Runner executes smartctl with the given arguments; replaced in tests.
type Runner func(ctx context.Context, args ...string) ([]byte, error)

// Scanner runs smartctl at most once per TTL and remembers the result. It is
// safe for concurrent use: the check and the inventory read the same scan.
type Scanner struct {
	run      Runner
	lookPath func(string) (string, error)
	// sysRoot: where /sys lives (tests); "" = "/".
	sysRoot string

	mu        sync.Mutex
	ttl       time.Duration
	statePath string
	snap      *Snapshot
	at        time.Time
	gen       uint64
	// last error counters per disk id + when they last rose (persisted).
	counters map[string]counterState
	loaded   bool
}

type counterState struct {
	Sum      int64 `json:"sum"`
	RisingAt int64 `json:"rising_at,omitzero"`
}

// NewScanner returns a scanner using the system smartctl.
func NewScanner() *Scanner {
	return &Scanner{ttl: DefaultTTL}
}

// NewScannerWith returns a scanner with its own smartctl runner and lookup
// (tests in other packages).
func NewScannerWith(run Runner, lookPath func(string) (string, error)) *Scanner {
	return &Scanner{ttl: DefaultTTL, run: run, lookPath: lookPath}
}

// SetStatePath names the file that keeps the error counters across agent
// restarts ("" = memory only).
func (s *Scanner) SetStatePath(p string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.statePath = p
	s.loaded = false
}

// SetTTL changes the rescan interval (the gateway's inventory interval).
func (s *Scanner) SetTTL(d time.Duration) {
	if d <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ttl = d
}

// Last returns the last scan without scanning; gen changes with every scan.
func (s *Scanner) Last() (snap *Snapshot, gen uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.snap, s.gen
}

// Get returns the current scan, rescanning when it is older than the TTL.
func (s *Scanner) Get(ctx context.Context, now time.Time) *Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	ttl := s.ttl
	if s.snap != nil && !s.snap.Available {
		// A missing smartctl may be installed any minute (the Proxmox
		// collector installs smartmontools) — look again sooner.
		ttl = min(ttl, retryAfterFail)
	}
	if s.snap != nil && now.Sub(s.at) < ttl {
		return s.snap
	}
	snap := s.scan(ctx, now)
	s.snap, s.at = snap, now
	s.gen++
	return snap
}

func (s *Scanner) runner() Runner {
	if s.run != nil {
		return s.run
	}
	return runSmartctl
}

func (s *Scanner) scan(ctx context.Context, now time.Time) *Snapshot {
	lp := s.lookPath
	if lp == nil {
		lp = exec.LookPath
	}
	if _, err := lp("smartctl"); err != nil {
		return &Snapshot{Available: false, Reason: "smartctl not installed (package smartmontools)", Disks: []Disk{}}
	}
	ctx, cancel := context.WithTimeout(ctx, scanTimeout)
	defer cancel()
	run := s.runner()
	out, err := run(ctx, "--scan-open", "-j")
	devs, perr := ParseScan(out)
	if perr != nil {
		reason := perr.Error()
		if err != nil {
			reason = err.Error()
		}
		return &Snapshot{Available: false, Reason: firstLine(reason), Disks: []Disk{}}
	}

	prev := map[string]Disk{}
	if s.snap != nil {
		for _, d := range s.snap.Disks {
			prev[d.Dev] = d
		}
	}
	disks := []Disk{}
	seen := map[string]bool{}
	// HP Smart Array (hpsa/cciss): the physical disks hide behind logical volumes, `--scan-open` lists none of them
	// (TR-FRA8-G7, 01.12.2026). Every controller gets `-d cciss,N` probes on one of its block devices.
	devs = append(devs, s.ccissDevices(ctx, run)...)
	for _, dev := range devs {
		if len(disks) >= MaxDisks || ctx.Err() != nil {
			break
		}
		dctx, dcancel := context.WithTimeout(ctx, deviceTimeout)
		// -n standby: never spin up a sleeping disk just to read it.
		out, _ := run(dctx, "-a", "-j", "-n", "standby", "-d", dev.Type, dev.Name)
		dcancel()
		d, res, err := ParseDevice(out, dev)
		// Same block device for every disk behind a controller (HP cciss, MegaRAID/PERC `megaraid,N` and
		// `sat+megaraid,N`: all `/dev/bus/0`): the bay number keeps them apart — in the reading AND in the lookup of
		// the previous one, or a sleeping disk would take over the reading of the last listed one (P615).
		if strings.HasPrefix(dev.Type, "cciss,") || strings.Contains(dev.Type, "megaraid,") {
			dev.Name += ":" + dev.Type
			if err == nil {
				d.Dev = dev.Name
			}
		}
		switch {
		case err != nil, res == Skip:
			// smartctl timed out or answered without a serial: a dying disk looks exactly like this. Carry the last
			// known reading forward instead of dropping the disk — the portal would take it for removed, mark its
			// service "vanished" and close the open SMART incident as resolved.
			p, ok := prev[clean(dev.Name)]
			if !ok {
				continue
			}
			d = p
		case res == Standby:
			p, ok := prev[clean(dev.Name)]
			if !ok {
				continue
			}
			p.Standby = true
			d = p
		}
		// One disk can show up twice (sat and scsi path, multipath).
		if seen[d.ID] {
			continue
		}
		seen[d.ID] = true
		disks = append(disks, d)
	}
	slices.SortFunc(disks, func(a, b Disk) int { return strings.Compare(a.Dev, b.Dev) })
	s.trackRising(disks, now)
	return &Snapshot{Available: true, Disks: disks}
}

// MaxCciss bounds the probes per HP Smart Array controller (a fully populated 25-bay shelf plus room).
const MaxCciss = 48

// ccissMissesInRow ends the probing of one controller: bays are numbered without gaps; the SAS expander card answers
// like a device but carries no capacity.
const ccissMissesInRow = 2

// ccissDevices finds HP Smart Array controllers (block devices of vendor HP/HPE, model LOGICAL VOLUME, one per SCSI
// host) and returns one `-d cciss,N` device per physical disk that answers with a capacity. Nothing to do elsewhere.
func (s *Scanner) ccissDevices(ctx context.Context, run Runner) []Device {
	root := s.sysRoot
	if root == "" {
		root = "/"
	}
	entries, err := os.ReadDir(filepath.Join(root, "sys", "block"))
	if err != nil {
		return nil
	}
	hosts := map[string]bool{}
	var out []Device
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "sd") {
			continue
		}
		base := filepath.Join(root, "sys", "block", name, "device")
		vendor := strings.ToUpper(strings.TrimSpace(readSmall(filepath.Join(base, "vendor"))))
		model := strings.ToUpper(strings.TrimSpace(readSmall(filepath.Join(base, "model"))))
		if (vendor != "HP" && vendor != "HPE") || model != "LOGICAL VOLUME" {
			continue
		}
		host := scsiHost(base)
		if host == "" || hosts[host] {
			continue
		}
		hosts[host] = true
		dev := "/dev/" + name
		misses := 0
		for n := 0; n < MaxCciss && misses < ccissMissesInRow && ctx.Err() == nil; n++ {
			typ := "cciss," + strconv.Itoa(n)
			dctx, dcancel := context.WithTimeout(ctx, deviceTimeout)
			info, _ := run(dctx, "-i", "-j", "-d", typ, dev)
			dcancel()
			if !ccissAnswers(info) {
				misses++
				continue
			}
			misses = 0
			out = append(out, Device{Name: dev, Type: typ})
		}
	}
	return out
}

// ccissAnswers: a disk behind the controller (serial and a capacity) — not an empty bay, not the expander card.
func ccissAnswers(out []byte) bool {
	var j struct {
		Serial       string `json:"serial_number"`
		UserCapacity struct {
			Bytes int64 `json:"bytes"`
		} `json:"user_capacity"`
	}
	if json.Unmarshal(out, &j) != nil {
		return false
	}
	return strings.TrimSpace(j.Serial) != "" && j.UserCapacity.Bytes > 0
}

// scsiHost: the `hostN` part of the device path (/sys/devices/…/host0/target0:1:0/0:1:0:0).
func scsiHost(devDir string) string {
	real, err := filepath.EvalSymlinks(devDir)
	if err != nil {
		return ""
	}
	for _, part := range strings.Split(real, string(filepath.Separator)) {
		if strings.HasPrefix(part, "host") && len(part) > 4 {
			if _, err := strconv.Atoi(part[4:]); err == nil {
				return part
			}
		}
	}
	return ""
}

func readSmall(p string) string {
	b, err := os.ReadFile(p) // #nosec G304 -- fixed sysfs attribute under the block device
	if err != nil || len(b) > 256 {
		return ""
	}
	return string(b)
}

// trackRising stamps RisingAt on every disk whose error counters went up
// since the last scan. The counters survive restarts in the state file —
// without it, a sector reallocated during a restart would go unnoticed.
func (s *Scanner) trackRising(disks []Disk, now time.Time) {
	if !s.loaded {
		s.counters = map[string]counterState{}
		if s.statePath != "" {
			if b, err := os.ReadFile(s.statePath); err == nil { // #nosec G304 -- own state file under the agent's StateDir
				_ = json.Unmarshal(b, &s.counters)
			}
		}
		s.loaded = true
	}
	next := map[string]counterState{}
	for i := range disks {
		d := &disks[i]
		sum := sumOf(d.Reallocated, d.Pending, d.Uncorrectable, d.MediaErrors)
		c, known := s.counters[d.ID]
		if known && sum > c.Sum {
			c.RisingAt = now.UnixMilli()
		}
		c.Sum = sum
		d.RisingAt = c.RisingAt
		next[d.ID] = c
	}
	changed := len(next) != len(s.counters)
	for k, v := range next {
		if s.counters[k] != v {
			changed = true
		}
	}
	s.counters = next
	if changed && s.statePath != "" {
		if b, err := json.Marshal(next); err == nil {
			_ = writeAtomic(s.statePath, b)
		}
	}
}

func sumOf(vals ...*int64) int64 {
	var s int64
	for _, v := range vals {
		if v != nil && *v > 0 {
			s += *v
		}
	}
	return s
}

// Hash is the inventory hash (sha256 of the JSON data).
func Hash(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func writeAtomic(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".smart-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, werr := tmp.Write(b)
	cerr := tmp.Close()
	if err := errors.Join(werr, cerr); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Chmod(name, 0o600); err != nil {
		_ = os.Remove(name)
		return err
	}
	return os.Rename(name, path)
}

func runSmartctl(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "smartctl", args...) // #nosec G204 -- fixed binary; device name/type pass devNameRE/devTypeRE
	cmd.Env = []string{"LANG=C", "LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	// smartctl reports disk problems through exit-status bits; the JSON on
	// stdout is still complete. Only an empty stdout is a failure.
	if len(bytes.TrimSpace(out)) == 0 && err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, errors.New(msg)
	}
	return out, nil
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return clean(s)
}

// Package mdraid reads the state of Linux software RAID arrays from
// /proc/mdstat: members, failed and spare devices, degraded slots and a
// running resync/recovery/reshape/check. The values are raw; the gateway
// judges them (shared/src/hostChecks → mdraid).
package mdraid

import (
	"bufio"
	"bytes"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// Path is where the kernel publishes the arrays.
const Path = "/proc/mdstat"

// MaxArrays bounds one report; more arrays than this is no server we watch.
const MaxArrays = 64

// Sync actions, as numbers for the check values (0 = none).
const (
	SyncNone = iota
	SyncResync
	SyncRecovery
	SyncReshape
	SyncCheck
	SyncRepair
)

var syncCodes = map[string]int{
	"resync": SyncResync, "recovery": SyncRecovery, "reshape": SyncReshape, "check": SyncCheck, "repair": SyncRepair,
}

// SyncName is the word for a sync code ("" for none).
func SyncName(code int) string {
	for k, v := range syncCodes {
		if v == code {
			return k
		}
	}
	return ""
}

// Member is one component device of an array.
type Member struct {
	Name    string // sdb1
	Failed  bool   // (F)
	Spare   bool   // (S)
	Journal bool   // (J)
}

// Array is one md device.
type Array struct {
	Name     string // md0
	Level    string // raid1, raid5, raid0, linear … ("" when inactive without one)
	Inactive bool
	ReadOnly bool
	Members  []Member
	// Slots from "[n/m]": Total devices the array wants, Active in sync.
	// Both 0 for levels without redundancy (raid0, linear), which print none.
	Total  int
	Active int
	Map    string // "[U_]"
	// Sync: SyncNone or the running action; Pct its progress, FinishMin the
	// kernel's estimate. Pending = the action waits (DELAYED/PENDING).
	Sync      int
	Pct       float64
	FinishMin float64
	Pending   bool
}

// Failed counts members marked (F).
func (a Array) Failed() int { return a.count(func(m Member) bool { return m.Failed }) }

// Spares counts members marked (S) that have not failed.
func (a Array) Spares() int { return a.count(func(m Member) bool { return m.Spare && !m.Failed }) }

// Degraded is the number of slots without an in-sync device.
func (a Array) Degraded() int {
	if a.Total > a.Active {
		return a.Total - a.Active
	}
	return 0
}

func (a Array) count(f func(Member) bool) int {
	n := 0
	for _, m := range a.Members {
		if f(m) {
			n++
		}
	}
	return n
}

var (
	headRE   = regexp.MustCompile(`^(md[A-Za-z0-9_\-/]+)\s*:\s*(active|inactive)\b(.*)$`)
	memberRE = regexp.MustCompile(`^([A-Za-z0-9_\-!.]+)\[(\d+)\]((?:\([A-Z]\))*)$`)
	slotsRE  = regexp.MustCompile(`\[(\d+)/(\d+)\]\s*\[([U_]+)\]`)
	syncRE   = regexp.MustCompile(`\b(resync|recovery|reshape|check|repair)\s*=\s*(?:([\d.]+)%|(DELAYED|PENDING))`)
	finishRE = regexp.MustCompile(`finish=([\d.]+)min`)
)

// Read parses the live /proc/mdstat. A missing file means no md driver —
// no arrays, no error.
func Read() ([]Array, error) {
	b, err := os.ReadFile(Path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return Parse(b), nil
}

// Parse reads the text of /proc/mdstat. Unknown lines are skipped; the
// format has grown over kernel versions and one odd line must not hide the
// arrays around it.
func Parse(b []byte) []Array {
	var (
		out []Array
		cur *Array
	)
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if m := headRE.FindStringSubmatch(strings.TrimSpace(line)); m != nil && !strings.HasPrefix(line, " ") {
			if len(out) >= MaxArrays {
				break
			}
			out = append(out, head(m[1], m[2], m[3]))
			cur = &out[len(out)-1]
			continue
		}
		if cur == nil {
			continue
		}
		if strings.TrimSpace(line) == "" {
			cur = nil
			continue
		}
		if m := slotsRE.FindStringSubmatch(line); m != nil {
			cur.Total, _ = strconv.Atoi(m[1])
			cur.Active, _ = strconv.Atoi(m[2])
			cur.Map = "[" + m[3] + "]"
		}
		if m := syncRE.FindStringSubmatch(line); m != nil {
			cur.Sync = syncCodes[m[1]]
			if m[3] != "" {
				cur.Pending = true
			} else {
				cur.Pct, _ = strconv.ParseFloat(m[2], 64)
			}
			if f := finishRE.FindStringSubmatch(line); f != nil {
				cur.FinishMin, _ = strconv.ParseFloat(f[1], 64)
			}
		}
	}
	return out
}

// head parses "active raid1 sdb1[1](F) sda1[0]" after the array name.
func head(name, state, rest string) Array {
	a := Array{Name: name, Inactive: state == "inactive"}
	for _, f := range strings.Fields(rest) {
		switch {
		case f == "(read-only)" || f == "(auto-read-only)":
			a.ReadOnly = true
		case strings.HasPrefix(f, "("):
			// other flags in parentheses: nothing we judge
		default:
			if m := memberRE.FindStringSubmatch(f); m != nil {
				flags := m[3]
				a.Members = append(a.Members, Member{
					Name:    strings.ReplaceAll(m[1], "!", "/"),
					Failed:  strings.Contains(flags, "(F)"),
					Spare:   strings.Contains(flags, "(S)"),
					Journal: strings.Contains(flags, "(J)"),
				})
			} else if a.Level == "" && len(a.Members) == 0 {
				a.Level = f
			}
		}
	}
	return a
}

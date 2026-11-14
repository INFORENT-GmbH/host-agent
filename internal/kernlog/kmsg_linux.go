//go:build linux

package kernlog

import (
	"bufio"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// Kmsg reads /dev/kmsg into a Tracker. The descriptor stays open between
// polls and is read non-blocking until EAGAIN: the first poll reads the whole
// ring buffer (everything since boot that the kernel still holds — an agent
// restart reconstructs the counts), later polls only what is new. Root (or
// CAP_SYSLOG) is needed; the agent runs as root.
//
// Plain unix.Read on purpose: os.File would hand the non-blocking fd to the
// Go poller, which parks the reader instead of returning EAGAIN.
type Kmsg struct {
	Path    string // "" = /dev/kmsg
	SysRoot string // "" = /; tests point it at a fixture tree

	mu      sync.Mutex
	fd      int
	open    bool
	tracker *Tracker
	err     error
}

// Tracker returns the counts, creating them with the boot time on first use.
func (k *Kmsg) Tracker() *Tracker {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.tracker == nil {
		k.tracker = NewTracker(bootTime(k.sysPath("proc/stat")))
		k.tracker.Alias = k.ataAlias
	}
	return k.tracker
}

// Err is the last open error (nil while the log is readable).
func (k *Kmsg) Err() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.err
}

// Poll reads every record not read yet.
func (k *Kmsg) Poll() error {
	t := k.Tracker()
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.open {
		path := k.Path
		if path == "" {
			path = "/dev/kmsg"
		}
		fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			k.err = err
			return err
		}
		k.fd, k.open, k.err = fd, true, nil
	}
	buf := make([]byte, 8192) // one record per read; the kernel caps a record below this
	for range 1_000_000 {
		n, err := unix.Read(k.fd, buf)
		switch {
		case errors.Is(err, unix.EAGAIN):
			return nil
		case errors.Is(err, unix.EPIPE):
			continue // records overwritten before we read them; the next read resumes
		case errors.Is(err, unix.EINTR):
			continue
		case err != nil:
			_ = unix.Close(k.fd)
			k.open, k.err = false, err
			return err
		case n == 0:
			return nil // a regular file in tests: end
		}
		if r, ok := ParseRecord(buf[:n]); ok {
			t.Add(r)
		}
	}
	return nil
}

// Close releases the descriptor.
func (k *Kmsg) Close() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.open {
		_ = unix.Close(k.fd)
		k.open = false
	}
}

func (k *Kmsg) sysPath(p string) string {
	root := k.SysRoot
	if root == "" {
		root = "/"
	}
	return filepath.Join(root, p)
}

// bootTime from "btime <unix seconds>" in /proc/stat; now if unreadable.
func bootTime(path string) time.Time {
	b, err := os.ReadFile(path) // #nosec G304 -- /proc/stat or a test fixture
	if err == nil {
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			if v, ok := strings.CutPrefix(sc.Text(), "btime "); ok {
				if s, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
					return time.Unix(s, 0)
				}
			}
		}
	}
	return time.Now()
}

var ataPathRE = regexp.MustCompile(`/(ata\d+)/`)

// ataAlias resolves ataN to the disk behind that port through the sysfs
// path of /sys/block/<disk> (…/ata3/host2/target2:0:0/2:0:0:0/block/sdc).
func (k *Kmsg) ataAlias(port string) string {
	entries, err := os.ReadDir(k.sysPath("sys/block"))
	if err != nil {
		return ""
	}
	for _, e := range entries {
		link, err := os.Readlink(filepath.Join(k.sysPath("sys/block"), e.Name()))
		if err != nil {
			continue
		}
		if m := ataPathRE.FindStringSubmatch(link); m != nil && m[1] == port {
			if d, ok := Disk(e.Name()); ok {
				return d
			}
		}
	}
	return ""
}

// Disks lists the whole disks in /sys/block that can have I/O errors of
// their own (see Disk): the items of the ioerrors check.
func (k *Kmsg) Disks() []string {
	entries, err := os.ReadDir(k.sysPath("sys/block"))
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, e := range entries {
		if d, ok := Disk(e.Name()); ok && !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}

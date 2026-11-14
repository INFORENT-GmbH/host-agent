// Package smart reads the SMART data of the physical disks with smartctl
// (smartmontools ≥ 7, JSON output) and keeps the disk inventory: model,
// serial, WWN, firmware, capacity and the wear and error counters the portal
// tracks over the years. Like the collectors it does not judge — the gateway
// applies thresholds (shared/src/hostChecks, plugin `smart`).
//
// The wire format of one disk (Disk) is the `disks` inventory; the gateway
// mirrors it in agent-gateway/src/disks.ts.
package smart

import (
	"encoding/json/v2"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// Disk is one physical disk as sent in the `disks` inventory. Pointer fields
// are omitted when smartctl does not report them — "unknown" is not 0.
type Disk struct {
	// ID is the identity across hosts and reboots: the WWN when the disk has
	// one, else model + serial. /dev names change with the probe order.
	ID       string `json:"id"`
	Dev      string `json:"dev"`
	Protocol string `json:"protocol"`       // ata, nvme, scsi
	Kind     string `json:"kind,omitzero"`  // hdd, ssd, nvme
	Model    string `json:"model,omitzero"` // vendor + product for SCSI
	Serial   string `json:"serial"`
	WWN      string `json:"wwn,omitzero"`
	Firmware string `json:"firmware,omitzero"`

	CapacityBytes int64  `json:"capacity_bytes,omitzero"`
	RPM           *int64 `json:"rpm,omitzero"`

	SmartPassed *bool    `json:"smart_passed,omitzero"`
	TempC       *float64 `json:"temp_c,omitzero"`
	PowerOnH    *int64   `json:"power_on_hours,omitzero"`
	PowerCycles *int64   `json:"power_cycles,omitzero"`
	// WearPct: 0 = new, 100 = rated endurance used up (NVMe percentage_used,
	// ATA device statistics or the vendor wear attributes).
	WearPct       *float64 `json:"wear_pct,omitzero"`
	Reallocated   *int64   `json:"reallocated,omitzero"`
	Pending       *int64   `json:"pending,omitzero"`
	Uncorrectable *int64   `json:"uncorrectable,omitzero"`
	MediaErrors   *int64   `json:"media_errors,omitzero"`
	CritWarning   *int64   `json:"crit_warning,omitzero"`
	SparePct      *float64 `json:"spare_pct,omitzero"`
	SpareThresh   *float64 `json:"spare_threshold_pct,omitzero"`
	WrittenBytes  *int64   `json:"written_bytes,omitzero"`
	ReadBytes     *int64   `json:"read_bytes,omitzero"`

	// RisingAt (Unix ms) is the last time one of the error counters
	// (reallocated, pending, uncorrectable, media errors) went up, as seen
	// by this agent. 0 = never.
	RisingAt int64 `json:"rising_at,omitzero"`
	// Standby: the disk was spun down at the last scan; the values are those
	// of the scan before (smartctl -n standby never wakes it).
	Standby bool `json:"standby,omitzero"`
}

// Device is one entry of `smartctl --scan-open`.
type Device struct {
	Name     string
	Type     string
	Protocol string
}

// Limits for what reaches the command line and the wire.
var (
	devNameRE = regexp.MustCompile(`^/dev/[A-Za-z0-9/_.,:-]{1,64}$`)
	devTypeRE = regexp.MustCompile(`^[a-z0-9][a-z0-9,_+-]{0,31}$`)
	// Hypervisor disks have no SMART worth tracking.
	virtualRE = regexp.MustCompile(`(?i)\b(qemu|vbox|vmware|virtual disk|virtual hd|msft virtual|xen|red hat virtio)\b`)
)

const maxText = 128

type scanJSON struct {
	Devices []struct {
		Name      string `json:"name"`
		Type      string `json:"type"`
		Protocol  string `json:"protocol"`
		OpenError string `json:"open_error"`
	} `json:"devices"`
}

// ParseScan reads `smartctl --scan-open -j`. Devices that could not be opened
// and anything that would not be a safe argument are skipped.
func ParseScan(out []byte) ([]Device, error) {
	var s scanJSON
	if err := json.Unmarshal(out, &s); err != nil {
		return nil, fmt.Errorf("smartctl --scan-open: %w", err)
	}
	var devs []Device
	seen := map[string]bool{}
	for _, d := range s.Devices {
		if d.OpenError != "" || !devNameRE.MatchString(d.Name) || !devTypeRE.MatchString(d.Type) {
			continue
		}
		k := d.Name + "\x00" + d.Type
		if seen[k] {
			continue
		}
		seen[k] = true
		devs = append(devs, Device{Name: d.Name, Type: d.Type, Protocol: strings.ToLower(d.Protocol)})
	}
	return devs, nil
}

type ataAttr struct {
	ID    int    `json:"id"`
	Name  string `json:"name"`
	Value int64  `json:"value"`
	Raw   struct {
		Value int64 `json:"value"`
	} `json:"raw"`
}

type nvmeLog struct {
	CriticalWarning  *int64   `json:"critical_warning"`
	Temperature      *float64 `json:"temperature"`
	AvailableSpare   *float64 `json:"available_spare"`
	SpareThreshold   *float64 `json:"available_spare_threshold"`
	PercentageUsed   *float64 `json:"percentage_used"`
	DataUnitsRead    *float64 `json:"data_units_read"`
	DataUnitsWritten *float64 `json:"data_units_written"`
	PowerCycles      *int64   `json:"power_cycles"`
	PowerOnHours     *int64   `json:"power_on_hours"`
	MediaErrors      *int64   `json:"media_errors"`
}

type scsiErr struct {
	TotalUncorrected   *int64 `json:"total_uncorrected_errors"`
	GigabytesProcessed string `json:"gigabytes_processed"`
}

type deviceJSON struct {
	Smartctl struct {
		ExitStatus int `json:"exit_status"`
		Messages   []struct {
			String string `json:"string"`
		} `json:"messages"`
	} `json:"smartctl"`
	Device struct {
		Name     string `json:"name"`
		Type     string `json:"type"`
		Protocol string `json:"protocol"`
	} `json:"device"`
	ModelName       string `json:"model_name"`
	SCSIVendor      string `json:"scsi_vendor"`
	SCSIProduct     string `json:"scsi_product"`
	SCSIModelName   string `json:"scsi_model_name"`
	SerialNumber    string `json:"serial_number"`
	FirmwareVersion string `json:"firmware_version"`
	SCSIRevision    string `json:"scsi_revision"`
	WWN             *struct {
		NAA uint64 `json:"naa"`
		OUI uint64 `json:"oui"`
		ID  uint64 `json:"id"`
	} `json:"wwn"`
	LogicalUnitID string `json:"logical_unit_id"`
	UserCapacity  struct {
		Bytes int64 `json:"bytes"`
	} `json:"user_capacity"`
	NVMeTotalCapacity int64  `json:"nvme_total_capacity"`
	LogicalBlockSize  int64  `json:"logical_block_size"`
	RotationRate      *int64 `json:"rotation_rate"`
	SmartSupport      *struct {
		Available bool `json:"available"`
	} `json:"smart_support"`
	SmartStatus *struct {
		Passed *bool `json:"passed"`
	} `json:"smart_status"`
	Temperature struct {
		Current *float64 `json:"current"`
	} `json:"temperature"`
	PowerOnTime struct {
		Hours *int64 `json:"hours"`
	} `json:"power_on_time"`
	PowerCycleCount *int64 `json:"power_cycle_count"`
	EnduranceUsed   struct {
		CurrentPercent *float64 `json:"current_percent"`
	} `json:"endurance_used"`
	ATAAttributes struct {
		Table []ataAttr `json:"table"`
	} `json:"ata_smart_attributes"`
	ATADeviceStatistics struct {
		Pages []struct {
			Table []struct {
				Name  string `json:"name"`
				Value *int64 `json:"value"`
			} `json:"table"`
		} `json:"pages"`
	} `json:"ata_device_statistics"`
	NVMe            *nvmeLog `json:"nvme_smart_health_information_log"`
	SCSIGrownDefect *int64   `json:"scsi_grown_defect_list"`
	SCSIPctUsed     *float64 `json:"scsi_percentage_used_endurance_indicator"`
	SCSIStartStop   struct {
		Accumulated *int64 `json:"accumulated_start_stop_cycles"`
	} `json:"scsi_start_stop_cycle_counter"`
	SCSIErrorLog struct {
		Read  scsiErr `json:"read"`
		Write scsiErr `json:"write"`
	} `json:"scsi_error_counter_log"`
}

// ataWear: attributes whose normalized value runs 100 → 0 over the rated
// endurance (Samsung Wear_Leveling_Count, SSD_Life_Left, Intel
// Media_Wearout_Indicator, Crucial/Micron Percent_Lifetime_Remain) — the
// same list as shared/src/pveStorage.ts (ATA_WEAR), so the SSH collector of
// the Proxmox nodes and the agent agree on a disk's wear.
var ataWear = []int{177, 231, 233, 202}

// Result of parsing one `smartctl -a -j` output.
type Result int

const (
	// OK: Disk is filled.
	OK Result = iota
	// Skip: no physical disk worth tracking (virtual, no serial, no SMART).
	Skip
	// Standby: the disk is spun down and was not woken.
	Standby
)

// ParseDevice reads `smartctl -a -j -n standby -d <type> <dev>`. smartctl
// sets exit-status bits for failing disks too, so the JSON is used whatever
// the exit code said — only output without a device is no disk.
func ParseDevice(out []byte, dev Device) (Disk, Result, error) {
	var j deviceJSON
	if err := json.Unmarshal(out, &j); err != nil {
		return Disk{}, Skip, fmt.Errorf("%s: %w", dev.Name, err)
	}
	for _, m := range j.Smartctl.Messages {
		if strings.Contains(strings.ToUpper(m.String), "STANDBY") {
			return Disk{}, Standby, nil
		}
	}
	proto := strings.ToLower(j.Device.Protocol)
	if proto == "" {
		proto = dev.Protocol
	}
	d := Disk{
		Dev:      clean(dev.Name),
		Serial:   clean(j.SerialNumber),
		Firmware: clean(firstOf(j.FirmwareVersion, j.SCSIRevision)),
	}
	switch {
	case proto == "nvme" || j.NVMe != nil:
		d.Protocol = "nvme"
	case proto == "scsi":
		d.Protocol = "scsi"
	default:
		d.Protocol = "ata"
	}
	d.Model = clean(j.ModelName)
	if d.Model == "" {
		d.Model = clean(firstOf(j.SCSIModelName, strings.TrimSpace(j.SCSIVendor+" "+j.SCSIProduct)))
	}
	if d.Serial == "" || virtualRE.MatchString(d.Model) || virtualRE.MatchString(j.SCSIVendor) {
		return Disk{}, Skip, nil
	}
	if j.SmartSupport != nil && !j.SmartSupport.Available && j.NVMe == nil {
		return Disk{}, Skip, nil
	}

	// Identity.
	switch {
	case j.WWN != nil && (j.WWN.NAA != 0 || j.WWN.OUI != 0 || j.WWN.ID != 0):
		d.WWN = fmt.Sprintf("0x%x%06x%09x", j.WWN.NAA, j.WWN.OUI, j.WWN.ID)
	case strings.HasPrefix(strings.ToLower(j.LogicalUnitID), "0x"):
		d.WWN = clean(strings.ToLower(j.LogicalUnitID))
	}
	if d.WWN != "" {
		d.ID = "wwn-" + d.WWN
	} else {
		d.ID = idText(d.Model + "_" + d.Serial)
	}

	d.CapacityBytes = j.UserCapacity.Bytes
	if d.CapacityBytes <= 0 {
		d.CapacityBytes = j.NVMeTotalCapacity
	}
	switch {
	case d.Protocol == "nvme":
		d.Kind = "nvme"
	case j.RotationRate != nil && *j.RotationRate > 0:
		d.Kind = "hdd"
		d.RPM = j.RotationRate
	case j.RotationRate != nil:
		d.Kind = "ssd"
	}

	if j.SmartStatus != nil && j.SmartStatus.Passed != nil {
		d.SmartPassed = j.SmartStatus.Passed
	}
	d.TempC = j.Temperature.Current
	d.PowerOnH = j.PowerOnTime.Hours
	d.PowerCycles = j.PowerCycleCount

	attr := func(id int) *ataAttr {
		for i := range j.ATAAttributes.Table {
			if j.ATAAttributes.Table[i].ID == id {
				return &j.ATAAttributes.Table[i]
			}
		}
		return nil
	}
	rawOf := func(id int) *int64 {
		if a := attr(id); a != nil {
			v := a.Raw.Value
			return &v
		}
		return nil
	}

	switch d.Protocol {
	case "nvme":
		n := j.NVMe
		if n != nil {
			d.WearPct = n.PercentageUsed
			d.MediaErrors = n.MediaErrors
			d.CritWarning = n.CriticalWarning
			d.SparePct = n.AvailableSpare
			d.SpareThresh = n.SpareThreshold
			if d.TempC == nil {
				d.TempC = n.Temperature
			}
			if d.PowerOnH == nil {
				d.PowerOnH = n.PowerOnHours
			}
			if d.PowerCycles == nil {
				d.PowerCycles = n.PowerCycles
			}
			// One NVMe data unit = 1000 × 512 bytes.
			d.WrittenBytes = units(n.DataUnitsWritten, 512_000)
			d.ReadBytes = units(n.DataUnitsRead, 512_000)
		}
	case "scsi":
		d.Reallocated = j.SCSIGrownDefect
		d.WearPct = j.SCSIPctUsed
		if d.PowerCycles == nil {
			d.PowerCycles = j.SCSIStartStop.Accumulated
		}
		if r, w := j.SCSIErrorLog.Read.TotalUncorrected, j.SCSIErrorLog.Write.TotalUncorrected; r != nil || w != nil {
			var sum int64
			if r != nil {
				sum += *r
			}
			if w != nil {
				sum += *w
			}
			d.Uncorrectable = &sum
		}
		d.WrittenBytes = gigabytes(j.SCSIErrorLog.Write.GigabytesProcessed)
		d.ReadBytes = gigabytes(j.SCSIErrorLog.Read.GigabytesProcessed)
	default:
		d.Reallocated = rawOf(5)
		d.Pending = rawOf(197)
		d.Uncorrectable = rawOf(198)
		if d.TempC == nil {
			if t := rawOf(194); t != nil {
				// The raw value packs min/max in the upper bytes.
				v := float64(*t & 0xff)
				d.TempC = &v
			}
		}
		d.WearPct = j.EnduranceUsed.CurrentPercent
		if d.WearPct == nil {
			d.WearPct = devStat(j, "Percentage Used Endurance Indicator")
		}
		if d.WearPct == nil && d.Kind == "ssd" {
			for _, id := range ataWear {
				if a := attr(id); a != nil && a.Value >= 0 && a.Value <= 100 {
					v := float64(100 - a.Value)
					d.WearPct = &v
					break
				}
			}
		}
		d.WrittenBytes = ataWritten(j, attr)
		d.ReadBytes = sectors(devStat(j, "Logical Sectors Read"), j.LogicalBlockSize)
	}
	if d.WearPct != nil {
		v := math.Max(0, math.Min(100, *d.WearPct))
		d.WearPct = &v
	}
	return d, OK, nil
}

// ataWritten prefers the device statistics (exact sectors); otherwise
// attribute 241 in the unit its name says (Total_LBAs_Written,
// Host_Writes_32MiB, Host_Writes_GiB …).
func ataWritten(j deviceJSON, attr func(int) *ataAttr) *int64 {
	if b := sectors(devStat(j, "Logical Sectors Written"), j.LogicalBlockSize); b != nil {
		return b
	}
	a := attr(241)
	if a == nil || a.Raw.Value <= 0 {
		return nil
	}
	n := strings.ToLower(a.Name)
	var unit int64
	switch {
	case strings.Contains(n, "32mib"):
		unit = 32 << 20
	case strings.Contains(n, "gib") || strings.Contains(n, "_gb"):
		unit = 1 << 30
	case strings.Contains(n, "lba") || strings.Contains(n, "written"):
		unit = j.LogicalBlockSize
		if unit <= 0 {
			unit = 512
		}
	default:
		return nil
	}
	if a.Raw.Value > math.MaxInt64/unit {
		return nil
	}
	v := a.Raw.Value * unit
	return &v
}

func devStat(j deviceJSON, name string) *float64 {
	for _, p := range j.ATADeviceStatistics.Pages {
		for _, e := range p.Table {
			if e.Name == name && e.Value != nil {
				v := float64(*e.Value)
				return &v
			}
		}
	}
	return nil
}

func sectors(n *float64, block int64) *int64 {
	if n == nil {
		return nil
	}
	if block <= 0 {
		block = 512
	}
	return units(n, float64(block))
}

func units(n *float64, size float64) *int64 {
	if n == nil || *n < 0 {
		return nil
	}
	v := *n * size
	if v >= math.MaxInt64 {
		return nil
	}
	b := int64(v)
	return &b
}

// gigabytes reads SCSI "gigabytes_processed" ("12345.678", 10^9 bytes).
func gigabytes(s string) *int64 {
	f, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil || f < 0 {
		return nil
	}
	return units(&f, 1e9)
}

func firstOf(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// clean makes vendor strings safe for the wire: no control characters,
// single spaces, bounded length.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > maxText {
		s = string(r[:maxText])
	}
	return s
}

// idText turns model + serial into an identifier without spaces.
func idText(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			return r
		}
		return '_'
	}, s)
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

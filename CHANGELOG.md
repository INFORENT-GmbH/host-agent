# Changelog

Every released version of the agent, newest first. A version that changes
shipped code gets a section here in the same change that bumps `VERSION`.
The portal shows these notes next to each release.

## 1.14.7 - 2026-12-26

- Reboot check: the newest installed kernel is now chosen by version, not by the
  file time of `/boot/vmlinuz-*`. A package of an older kernel series built later
  no longer keeps the check on "reboot needed" after the reboot.
- Windows: CD/DVD and ISO drives (CDFS/UDF, e.g. a ConfigDrive or virtio-win ISO)
  are no longer monitored as file systems that are always 100 % full.
- SMART behind MegaRAID/PERC: disks that share `/dev/bus/0` are kept apart by
  their `megaraid,N` type, so a sleeping disk no longer shows the reading of
  another one.

## 1.14.6 - 2026-12-25

- Windows: the service and `install.ps1` no longer abort with "executable name is
  not <brand>-agent". The brand is now read from `<brand>-agent.exe` as well.
- A full or read-only disk no longer silences the agent: when a frame cannot be
  buffered it is sent unbuffered over the open connection, and a half-written
  record is cut off so later frames stay readable.
- A check that fails once (a local check script times out, D-Bus is briefly
  gone) no longer drops its services from the discovery. The portal used to mark
  them "vanished" and close an open incident as resolved.
- SMART: a disk whose `smartctl` call times out or answers without a serial keeps
  its last reading instead of being reported as removed.
- SNMP: a lost ifTable walk or an exhausted poll budget now counts as a failed
  poll. Before, the poll sent a discovery without ports and doubled the next
  poll's traffic rates.

## 1.14.5 - 2026-12-14

- A frame the gateway rejects is now counted even when the agent was still
  writing as the gateway closed the connection. Before, that rejection went
  uncounted and the frame was sent once more before quarantine.

## 1.14.4 - 2026-12-14

- Windows: the service now sets its own recovery actions (restart after
  10 s, then after 60 s) at every start when they are missing. Installs
  from the MSI had none, so a crashed agent stayed down; existing installs
  are fixed on their first start after this update.
- Windows setup (`install.ps1`): no longer fails on Windows Server 2016 and
  2019 (.NET before 4.8) before the download. TLS 1.3 is enabled only where
  the system supports it; TLS 1.2 is always on.
- One invalid entry no longer costs the whole frame: text with control
  characters, invalid UTF-8 or above the length limit (for example from an
  SNMP device, a mount point or an interface name) is cleaned and cut, and
  entries with invalid names are dropped before sending. Before, the whole
  tick of checks or metrics was discarded.
- A buffered frame the gateway rejects three times in a row is logged and
  dropped ("frame quarantined") instead of being resent after every
  reconnect forever, which held back every frame behind it.
- SNMP satellite: device strings are cut by characters, not bytes, so a
  long name can no longer end in a broken character.

## 1.14.3 - 2026-12-10

- Built with Go 1.27.5, which fixes excessive CPU usage in the standard
  library's HTTP/2 handling when many trailers are forwarded.

## 1.14.2 - 2026-12-01

- Disk inventory: the physical disks behind an HP Smart Array controller
  (driver `hpsa`, e.g. ProLiant G7 with P410i) are found and read with
  `smartctl -d cciss,N` — `smartctl --scan-open` lists none of them. One
  logical volume per controller is probed bay by bay; empty bays and the SAS
  expander card are skipped. The device reads `/dev/sda:cciss,3`.

## 1.14.1 - 2026-11-19

- Dependencies updated: gosnmp 1.47, gopsutil 4.26.10, golang.org/x/sys
  0.50. No change in behaviour.

## 1.14.0 - 2026-11-14

- New `mdraid` check: every Linux software RAID array in `/proc/mdstat`
  with its slots (`[2/1] [U_]`), failed and spare members and a running
  resync, recovery, reshape or check (progress and estimated finish).
- New `ioerrors` check, one per whole disk (`sda`, `nvme0`, `vda`): disk
  errors from the kernel log (`/dev/kmsg`) — failed block requests,
  unreadable sectors ("critical medium error"), buffer I/O errors, NVMe
  command timeouts and controller resets, ATA link resets — counted for
  the last 24 hours and since boot. A restarted agent re-reads the kernel
  buffer, so nothing since boot is lost.
- Self-update: when the apt repository does not carry the requested
  version yet, the update reports "package not available yet" (exit 75)
  instead of apt's generic failure, so the portal retries it later and
  does not count it against the release.

## 1.13.0 - 2026-11-14

- New `smart` check and `disks` inventory: where smartmontools (≥ 7) is
  installed, the agent reads every physical disk once per inventory
  interval (default hourly) with `smartctl -j` — ATA/SATA, NVMe and SAS.
  It reports model, serial, WWN, firmware, capacity, type, the overall
  SMART verdict, temperature, power-on hours, power cycles, wear,
  reallocated/pending/uncorrectable sectors, NVMe media errors and spare,
  and the data written. Sleeping disks are not woken (`-n standby`);
  virtual disks are skipped. Without smartctl the inventory says so.
- Error counters are remembered across restarts (`smart.json` in the
  state directory), so a rising sector count is reported even when it
  happened while the agent was restarting.

## 1.12.3 - 2026-11-11

- Built with Go 1.27.4, which fixes a crash in the standard library's
  HTTP/1 handling (MaxBytesReader header race).

## 1.12.2 - 2026-10-21

- Built with Go 1.27.3, which makes the standard library distrust
  compromised intermediate certificates when verifying the portal's TLS
  certificate.

## 1.12.1 - 2026-10-09

- Built with Go 1.27.2, which fixes security issues in the standard
  library's HTTP/2 client and MIME header parsing used by the agent's
  connection to the portal.

## 1.12.0 - 2026-10-05

- Memory on Linux is now broken down into free memory, page cache, buffers
  and shared memory (tmpfs), so memory held by programs can be told apart
  from cache the kernel hands back on demand.
- New `processes` collector: every 30 s the ten process names holding the
  most memory (private memory on Linux, working set on Windows), summed per
  name with the number of processes, plus the total number of processes and
  (Linux) zombies. Only names are sent, never command lines.
- New `kernel` collector (Linux): pressure stall information for CPU, memory
  and I/O, OOM kills since boot, running and blocked tasks, open file
  handles and TCP sockets (in use, TIME_WAIT).

## 1.11.2 - 2026-10-05

- Windows self-update: the release manifest must carry a valid signature by
  the release key built into the agent; an unsigned or foreign-signed
  manifest is refused. Previously the MSI was only checked against the
  checksum in that same, unsigned manifest.
- Windows: the agent refuses to start when its configuration or state
  directory is not owned and writable by SYSTEM/Administrators only, or is a
  junction. The self-update writes the installer under a random name and
  starts `msiexec` from the system directory.

## 1.11.1 - 2026-10-04

- Updated dependencies (gopsutil 4.26.9, go-ole 1.3.0). No behaviour change.

## 1.11.0 - 2026-10-01

- Each filesystem now reports the stable `/dev/disk/by-id` names of the disks
  beneath it (through partitions, LVM and RAID), so the portal can map disk
  usage to the volumes of a cloud server.

## 1.10.1 - 2026-09-30

- Fixed: a successful self-update on Linux was reported as failed
  (`signal: terminated`). The `systemd-run` client dies with the old service;
  the agent now leaves that case unreported and the restarted agent confirms
  the update.

## 1.10.0 - 2026-09-28

- Metrics frames sent for live views are marked as `live`, so the portal can
  update server lists every second without storing those samples twice.

## 1.9.1 - 2026-09-28

- Source published under the Apache 2.0 licence; the Go module path is now
  `github.com/INFORENT-GmbH/host-agent`. No functional change.

## 1.9.0 - 2026-09-21

- SNMP poller for network devices (v2c and v3): ports, CPU, memory and
  sensors of routers and switches, reported like any local host. A satellite
  agent polls the devices assigned to it.

## 1.8.0 - 2026-09-21

- Windows setup script (`install.ps1`) and self-update via MSI. The MSI is
  verified against the signed channel manifest before it runs.

## 1.7.0 - 2026-09-21

- Release builds include a Windows binary and a per-brand MSI package.

## 1.6.0 - 2026-09-21

- Runs as a Windows service and logs to the Windows event log;
  `service install|uninstall|start|stop` for manual setups.
- Windows checks: services, pending Windows updates (offline search), pending
  reboot.

## 1.5.0 - 2026-09-21

- Windows support groundwork: machine ID, system info, configuration paths
  and file permissions (ACLs) on Windows; local checks run there too.

## 1.4.0 - 2026-09-20

- The apt source uses the `agent` component; package installation rewrites
  existing `main` sources.

## 1.3.2 - 2026-09-18

- Setup: `--fix-clone-id` regenerates a duplicate machine ID without asking
  (for cloned cloud servers) when enrolment is rejected because of it.

## 1.3.1 - 2026-09-18

- Setup restarts the service instead of `enable --now`, so a re-enrolment
  replaces an agent that is already running with the old token.

## 1.3.0 - 2026-09-18

- Setup: `--token-file` and `--uninstall`.

## 1.2.0 - 2026-09-17

- Clear instructions when enrolment is rejected (for example a cloned machine
  ID). Setup offers to regenerate the machine ID and supports `--reinstall`.

## 1.1.0 - 2026-09-17

- `enroll -channel stable|testing|off` and `enroll -local-checks=false` set
  the update channel and local checks during setup.

## 1.0.0 - 2026-09-17

- First release built and published by the portal.

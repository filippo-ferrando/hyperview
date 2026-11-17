# Alerts

- [Events and conditions](#events-and-conditions)
- [Severities](#severities)
- [Where alerts come from](#where-alerts-come-from)
- [Muting and tuning](#muting-and-tuning)
- [Rules](#rules)

## Events and conditions

Every alert is one of two kinds:

- **Events** are one-off occurrences: a fatal signal to a hypervisor, an OOM kill, a kernel
  oops. Repeats of the same event within the deduplication window (`dedup`, 1 minute) are
  merged into one alert with a count. When the window closes on an event that repeated, a
  `summary` transition reports the total.
- **Conditions** compare a sampled value with a warning and a critical threshold: run-queue
  latency, exit rate, free memory, pressure, latency, drops. A condition fires after holding
  for `raise_after` (3s), can escalate or de-escalate while active, and resolves after staying
  below `threshold × clear_ratio` (0.8) for `clear_after` (10s). A condition whose subject
  disappears (the VM stopped, the metric is no longer available) resolves at once.

The transitions written in headless mode (`raised`, `escalated`, `resolved`, `summary`) are
described in [Headless mode](headless.md#alert-transitions).

## Severities

| Letter | Severity | journald priority |
| --- | --- | --- |
| I | info | 6 |
| W | warning | 4 |
| C | critical | 2 |

In the UI, `a` lists every alert and `f` sets the minimum severity shown.

## Where alerts come from

| Source | Produces |
| --- | --- |
| `metrics` | conditions evaluated on every collection tick, and events for counters that moved or states that changed |
| `ebpf` | events from the eBPF ring buffer: signals, exits, `KVM_RUN` errors, abnormal KVM exits, injected exceptions, OOM victims, machine checks |
| `kmsg` | events classified from the kernel log: oopses, lockups, storage and hardware errors, KVM and VFIO warnings |

Events are attributed to VMs by PID, including vCPU thread IDs found in kernel messages. The
same OOM kill seen by eBPF and in the kernel log becomes one alert. At startup, kernel log
records from the last 10 minutes (`kmsg.replay`) are replayed, so a crash just before
hyperview started is still reported.

## Muting and tuning

Alert behavior is set in the [configuration file](configuration.md):

```toml
[alerts]
mute = ["vm.appeared", "vm.disappeared"]   # never raise these rules
dedup = "5m"                               # merge repeats over a longer window

[thresholds]
runq_p99_us = { warn = 10000, crit = 30000 }
```

Thresholds and their defaults are listed in [Configuration](configuration.md#thresholds).

## Rules

### CPU, scheduling and KVM

| Rule | Severity | Raised when |
| --- | --- | --- |
| `vcpu.runq_latency` | W/C | vCPU run-queue delay p99 above threshold |
| `kvm.exit_storm` | W/C | VM exits per vCPU above threshold |
| `kvm.run_error` | W/C | `KVM_RUN` failed (`EFAULT` is critical) |
| `kvm.exit_internal_error`, `kvm.exit_fail_entry` | C | KVM cannot keep running the vCPU |
| `kvm.exit_shutdown`, `kvm.exit_memory_fault`, … | W | other abnormal `KVM_EXIT_*` |
| `kvm.exit_system_event` | I | guest asked for shutdown, reset or crash |
| `kvm.emulation_failure` | W | instruction emulation failed |
| `kvm.guest_exception` | W/C | `#DF` (W) or `#MC` (C) injected into a guest |
| `kvm.message`, `kvm.vfio` | W | KVM or VFIO warnings in the kernel log |

### Lifecycle

| Rule | Severity | Raised when |
| --- | --- | --- |
| `vm.crashed`, `vm.paused_error` | C | guest crashed, or paused on I/O error, watchdog or panic |
| `vm.state` | I/C | state change (critical when it crashed or failed) |
| `vm.signal` | W/C | fatal signal to a hypervisor (`SIGKILL`/`SIGTERM` are W, with the sender) |
| `vm.process_exit` | I/W/C | hypervisor exited (killed by a signal: C) |
| `vm.segfault`, `vm.trap` | C | hypervisor crash in the kernel log |
| `vm.migration` | I/W | migration started, finished or failed |
| `vm.appeared`, `vm.disappeared` | I | VM discovered or gone |

### Memory and pressure

| Rule | Severity | Raised when |
| --- | --- | --- |
| `mem.guest_low`, `mem.guest_swap_in`, `mem.host_major_faults`, `host.mem_low` | W/C | memory thresholds |
| `mem.oom_kill` | W/C | OOM kill (critical for a hypervisor) |
| `mem.hugetlb_fail`, `mem.alloc_failure` | W | allocation failures |
| `host.psi_cpu_some`, `host.psi_mem_some`, `host.psi_mem_full`, `host.psi_io_full` | W/C | pressure above threshold |

### Storage

| Rule | Severity | Raised when |
| --- | --- | --- |
| `io.disk_latency`, `io.vm_latency` | W/C | block latency p99 above threshold |
| `io.disk_errors`, `io.vm_disk_errors` | C | failed I/O requests |
| `io.fs_error`, `io.nvme`, `io.scsi`, `io.md`, `io.blk_mq_hang` | C | storage errors in the kernel log |
| `io.ata` | W | ATA link errors |

### Network

| Rule | Severity | Raised when |
| --- | --- | --- |
| `net.drops` | W/C | interface drops above threshold |
| `net.errors` | W | interface errors |
| `net.tx_timeout` | C | NIC transmit timeout |
| `net.link_down` | W | link down |

### Host kernel and hardware

| Rule | Severity | Raised when |
| --- | --- | --- |
| `kernel.oops`, `kernel.panic`, `kernel.bug`, `kernel.soft_lockup`, `kernel.hard_lockup`, `kernel.rcu_stall` | C | kernel failures |
| `kernel.warning`, `kernel.hung_task`, `kernel.hrtimer`, `kernel.clocksource`, `kernel.critical` | W | kernel warnings |
| `hw.mce` | W/C | machine check (corrected: W) |
| `hw.edac_ue`, `hw.memory_failure` | C | uncorrected memory errors |
| `hw.edac_ce`, `hw.thermal` | W | corrected memory errors, thermal throttling |
| `hw.pcie_aer` | I/C | PCIe errors (uncorrected or fatal: C) |

# Configuration

- [The file](#the-file)
- [General](#general)
- [Probes](#probes)
- [Kernel log](#kernel-log)
- [QMP](#qmp)
- [Alerts](#alerts)
- [Thresholds](#thresholds)
- [Examples](#examples)

## The file

Everything works without a configuration file. hyperview reads
`/etc/hyperview/config.toml` when it exists, or the file given with `--config`. The packaged
file, also in [`packaging/config.toml`](../packaging/config.toml), lists every key commented
out with its default.

Every key is optional. Unknown keys are rejected, so a typo stops hyperview with an error
instead of being silently ignored. The `--interval`, `--log-level` and `--listen` flags
override the matching keys.

Durations use Go syntax: `500ms`, `5s`, `10m`.

## General

| Key | Default | Description |
| --- | --- | --- |
| `interval` | `"1s"` | Collection and UI refresh interval |
| `log_level` | `"info"` | `debug`, `info`, `warn` or `error` |
| `listen` | `""` | Address of the Prometheus endpoint; empty disables it. See [Prometheus](prometheus.md). |

## Probes

```toml
[probes]
disabled = []
```

`disabled` lists eBPF features to skip: `kvm-exits`, `kvm-errors`, `kvm-irq`, `kvm-halt`,
`runqueue`, `lifecycle`, `block`, `net-drops`, `oom`, `mce`. What each one hooks is in
[Architecture](architecture.md#probes-and-maps).

## Kernel log

```toml
[kmsg]
enabled = true
replay = "10m"
```

| Key | Default | Description |
| --- | --- | --- |
| `enabled` | `true` | Follow `/dev/kmsg` for oopses, lockups, hardware and I/O errors |
| `replay` | `"10m"` | Kernel log records this old are still reported at startup |

## QMP

```toml
[qmp]
enabled = false
interval = "5s"
timeout = "500ms"
```

For QEMU guests not managed by libvirt (Proxmox, plain QEMU), hyperview can poll their QMP
socket for the run state, per-disk statistics and migration progress.

| Key | Default | Description |
| --- | --- | --- |
| `enabled` | `false` | Poll QMP sockets |
| `interval` | `"5s"` | How often each VM is polled |
| `timeout` | `"500ms"` | Connect and query timeout |

It is off by default because QMP serves one client at a time: while hyperview queries a VM,
other management tools (Proxmox's `qm`, for example) briefly wait.

## Alerts

```toml
[alerts]
mute = []
history = 1000
dedup = "1m"
raise_after = "3s"
clear_after = "10s"
clear_ratio = 0.8
```

| Key | Default | Description |
| --- | --- | --- |
| `mute` | `[]` | Rule IDs that never raise alerts, for example `["vm.appeared", "vm.disappeared"]` |
| `history` | `1000` | Past alerts kept in memory |
| `dedup` | `"1m"` | Repeats of the same event within this window are merged |
| `raise_after` | `"3s"` | A condition must hold this long before it fires |
| `clear_after` | `"10s"` | ...and stay below `threshold × clear_ratio` this long before it resolves |
| `clear_ratio` | `0.8` | Hysteresis for resolving conditions |

The rule IDs are listed in [Alerts](alerts.md#rules).

## Thresholds

Each threshold has a `warn` and a `crit` level. `0` disables a level.

```toml
[thresholds]
runq_p99_us = { warn = 5000, crit = 20000 }
```

| Key | Warn | Crit | Measures |
| --- | --- | --- | --- |
| `runq_p99_us` | 5000 | 20000 | vCPU run-queue delay p99, µs |
| `vcpu_exit_rate` | 100000 | 250000 | VM exits per second per vCPU |
| `guest_mem_free_pct` | 10 | 5 | guest usable memory, %; lower is worse |
| `guest_swap_in_kibs` | 1024 | 10240 | guest swap-in, KiB/s |
| `major_fault_rate` | 100 | 1000 | hypervisor major page faults per second |
| `host_mem_free_pct` | 10 | 5 | host `MemAvailable`, %; lower is worse |
| `psi_cpu_some` | 50 | 80 | `/proc/pressure/cpu` some avg10, % |
| `psi_mem_some` | 10 | 30 | `/proc/pressure/memory` some avg10, % |
| `psi_mem_full` | 5 | 15 | `/proc/pressure/memory` full avg10, % |
| `psi_io_full` | 10 | 30 | `/proc/pressure/io` full avg10, % |
| `disk_p99_us` | 50000 | 200000 | host block device latency p99, µs |
| `vm_block_p99_us` | 50000 | 200000 | latency of a VM's block I/O p99, µs |
| `net_drop_rate` | 10 | 100 | drops per second per VM interface |

## Examples

A busy, overcommitted host where some run-queue delay is expected:

```toml
[thresholds]
runq_p99_us = { warn = 20000, crit = 50000 }
psi_cpu_some = { warn = 80, crit = 0 }   # warning only
```

A Proxmox host, quieter about VMs coming and going:

```toml
listen = ":9850"

[qmp]
enabled = true

[alerts]
mute = ["vm.appeared", "vm.disappeared"]
```

Skipping probes you don't need:

```toml
[probes]
disabled = ["net-drops", "mce"]
```

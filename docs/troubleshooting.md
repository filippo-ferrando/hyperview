# Troubleshooting

- [Start with the status view](#start-with-the-status-view)
- [A probe is inactive](#a-probe-is-inactive)
- [No eBPF metrics at all](#no-ebpf-metrics-at-all)
- [A VM is missing](#a-vm-is-missing)
- [Proxmox or plain QEMU VMs show no run state or disk stats](#proxmox-or-plain-qemu-vms-show-no-run-state-or-disk-stats)
- [No kernel log alerts](#no-kernel-log-alerts)
- [Too many alerts](#too-many-alerts)
- [hyperview refuses to start](#hyperview-refuses-to-start)
- [Known limitations](#known-limitations)
- [Reporting a bug](#reporting-a-bug)

## Start with the status view

Press `p` in the UI. It lists every data source (libvirt, eBPF, kernel log, QMP) and every
eBPF probe with its state and, when it is not attached, the reason. `L` shows hyperview's own
log. In headless mode the same information is in the log (`journalctl -u hyperview`) and in
the `hyperview_probe_attached`, `hyperview_ebpf_enabled` and `hyperview_kmsg_following`
[metrics](prometheus.md).

## A probe is inactive

| State | Meaning | What to do |
| --- | --- | --- |
| `attached` | Working | |
| `unavailable` | The kernel lacks the hook: the module is not loaded, the architecture has no such tracepoint (`mce` on arm64), or the kernel is too old | For the KVM probes, load the module (`modprobe kvm_intel` or `kvm_amd`). Otherwise nothing: only that metric is missing. |
| `failed` | The hook exists but loading or attaching failed, for example a verifier rejection | Report it with the reason shown and your kernel version. See [Reporting a bug](#reporting-a-bug). |
| `disabled` | Turned off in `[probes] disabled` | Remove it from the [configuration](configuration.md#probes). |

Each probe is independent: an inactive one disables only the metrics and alerts it feeds.

## No eBPF metrics at all

No KVM exits, run-queue latency or block latency anywhere, and the status view shows eBPF as
off:

- **Not root.** Run with `sudo`, or grant `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_PTRACE` and
  `CAP_SYSLOG`. See [Permissions](installation.md#permissions).
- **No BTF.** `/sys/kernel/btf/vmlinux` must exist. Kernels built without
  `CONFIG_DEBUG_INFO_BTF=y` cannot run hyperview's probes.
- **Kernel older than 5.8.** Check `uname -r`.
- **Lockdown.** In `confidentiality` mode (`cat /sys/kernel/security/lockdown`) the kernel
  blocks eBPF tracing even for root. This is often enabled together with Secure Boot.

hyperview keeps running with libvirt and `/proc` data in all these cases.

## A VM is missing

hyperview finds VMs in two ways: through libvirt, and by scanning `/proc` for processes that
hold a KVM VM file descriptor (`anon_inode:kvm-vm`).

- **libvirt VMs**: check that `libvirtd` or `virtqemud` is running and its socket is in
  `/run/libvirt/`. The status view shows the socket in use.
- **Other hypervisors**: the `/proc` scan needs to read other users' processes, so without
  root (or `CAP_SYS_PTRACE`) guests owned by another user are invisible.
- A VM that is defined but not running has no process and shows only through libvirt.

## Proxmox or plain QEMU VMs show no run state or disk stats

Guests outside libvirt are found through `/proc`, which gives CPU, memory, tap network stats
and process-level disk throughput, but not the run state, per-disk statistics or migration
progress. Turn on QMP polling for those:

```toml
[qmp]
enabled = true
```

QMP serves one client at a time, so polling can briefly delay other tools that use it. See
[QMP](configuration.md#qmp).

## No kernel log alerts

- hyperview needs `CAP_SYSLOG` (or root) to read `/dev/kmsg`.
- Check that `[kmsg] enabled` is not set to `false`.
- Under a custom systemd unit, `PrivateDevices=yes` or `ProtectKernelLogs=yes` hide
  `/dev/kmsg`. The packaged unit leaves both off.

## Too many alerts

- Mute rules you don't care about: `[alerts] mute = ["vm.appeared", "vm.disappeared"]`.
- Raise thresholds for your workload, for example `runq_p99_us` on an overcommitted host.
- Lengthen `raise_after` to ignore short spikes, or `dedup` to merge repeats longer.

See [Configuration](configuration.md#alerts).

## hyperview refuses to start

- **Unknown configuration key.** Unknown keys are rejected on purpose; the error names the
  key. Compare with [`packaging/config.toml`](../packaging/config.toml).
- **Address in use.** Another process holds the `--listen` port (default `9850`). Pick another
  address with `--listen=ADDR`.

## Known limitations

- Run-queue and block latency percentiles are computed from log2 histograms, so values are
  accurate to a power of two.
- QMP polling is opt-in and only covers QEMU guests with a server-mode QMP socket on their
  command line.
- Network stats for unmanaged guests come from their tap devices; guests using other
  backends (vhost-user, passthrough NICs) show no network traffic.
- Process-level disk throughput (`/proc/<pid>/io`) for unmanaged guests has no per-disk
  breakdown without QMP.

## Reporting a bug

Include:

- the hyperview version (`hyperview --version`),
- the distribution, kernel version (`uname -r`) and architecture,
- the hypervisor (libvirt, Proxmox, Firecracker, …) and its version,
- the status view (`p`) and the relevant part of the log (`L`, or `journalctl -u hyperview`),
  ideally with `--log-level debug`.

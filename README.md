<p align="center">
  <img src="docs/assets/header.jpg" alt="hyperview" width="800">
</p>

<p align="center">
  <strong>A terminal monitor for KVM virtual machines, instrumented with eBPF.</strong><br>
  See what every guest is doing on the host, and get told when something breaks.
</p>

<p align="center">
  hyperview shows CPU, memory, network, disk, KVM exits and scheduler latency for every
  guest on a Linux host, and watches the guests, the hypervisor processes and the host
  kernel for problems, raising alerts as they happen. Run it as a TUI, or headless with
  alerts to journald and metrics for Prometheus.
</p>

<p align="center">
  <a href="https://git.fferrando.cc/rdfilippo/hyperview/actions?workflow=ci.yml"><img alt="CI" src="https://git.fferrando.cc/rdfilippo/hyperview/actions/workflows/ci.yml/badge.svg?label=ci"></a>
  <a href="https://git.fferrando.cc/rdfilippo/hyperview/releases"><img alt="Release" src="https://img.shields.io/gitea/v/release/rdfilippo/hyperview?gitea_url=https%3A%2F%2Fgit.fferrando.cc&label=release&color=2ea043"></a>
  <a href="go.mod"><img alt="Go" src="https://img.shields.io/badge/go-1.27-00ADD8?logo=go&logoColor=white"></a>
  <img alt="Platforms" src="https://img.shields.io/badge/linux%205.8%2B-amd64%20%7C%20arm64-1d2840">
  <a href="LICENSE"><img alt="License: GPL-3.0-or-later" src="https://img.shields.io/badge/license-GPL--3.0--or--later-blue"></a>
</p>

<p align="center">
  <a href="#features">Features</a> ·
  <a href="#what-it-watches">What it watches</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#usage">Usage</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="#contributing">Contributing</a> ·
  <a href="#license">License</a>
</p>

---

## Features

- **Any KVM userspace.** libvirt, Proxmox, plain QEMU, Firecracker, cloud-hypervisor, crosvm
  and kvmtool guests are discovered on their own, with no configuration.
- **Any distribution.** Linux 5.8+ with kernel BTF (Arch, Fedora, Debian 11+, Ubuntu 20.10+,
  RHEL/Alma/Rocky 9, Proxmox VE 7+), on x86_64 (Intel VMX, AMD SVM) and arm64.
- **Deep KVM visibility.** Exits per second by decoded reason (VMX, SVM, arm64 ESR), returns to
  userspace by `KVM_EXIT_*`, interrupt and exception injection, halt polling, and run-queue
  delay for every vCPU thread.
- **Alerts, not just graphs.** About 60 rules cover guest crashes, hypervisor kills,
  exit storms, starved vCPUs, OOM kills, slow or failing disks, packet drops, kernel oopses,
  lockups, machine checks and PCIe errors.
- **Headless mode.** Alert transitions go to journald as structured records (or JSON lines on
  stdout), and `--listen` serves Prometheus metrics. A hardened systemd unit is included.
- **Degrades gracefully.** Every eBPF probe attaches on its own: a missing tracepoint disables
  only the metric it feeds. Without root, hyperview still runs on libvirt and `/proc` data.
- **A single static binary.** The eBPF object is embedded; packages for deb, rpm, Arch and
  Alpine are built with `make package`.
- **Adapts to the terminal.** The UI fits down to about 60 columns, hiding the least important
  columns first.

## What it watches

| Area | Metrics | Problems detected |
| --- | --- | --- |
| CPU & scheduling | per-VM and per-vCPU usage, host CPU, run-queue delay per vCPU thread, CPU pressure | starved vCPUs, CPU pressure |
| KVM | exits/s by reason, `KVM_EXIT_*`, IRQ/exception injection, halt polling | exit storms, `KVM_RUN` errors, internal errors, emulation failures, `#DF`/`#MC` in a guest |
| Memory | configured/balloon/guest memory, host RSS, guest swap, page faults, pressure | low guest memory, swapping, OOM kills, hugetlb failures, low host memory |
| Disk | per-disk throughput/IOPS/errors, per-VM block latency, host device latency | slow devices, I/O and filesystem errors, NVMe/SCSI/ATA/md failures |
| Network | per-interface throughput, packets, errors, drops with kernel drop reasons | drops, interface errors, transmit timeouts, link down |
| Lifecycle | state, reason, migration progress | crashed or error-paused guests, hypervisor crashes and kills, failed migrations |
| Host kernel | | oops, `BUG`, panic, lockups, RCU stalls, hung tasks, MCE, EDAC, PCIe AER, thermal |

Every rule is listed in [Alerts](docs/alerts.md).

## Quick start

Download the package for your distribution from the
[releases page](https://git.fferrando.cc/rdfilippo/hyperview/releases) and install it:

```sh
sudo dpkg -i hyperview_*_amd64.deb                   # Debian, Ubuntu, Proxmox
sudo dnf install ./hyperview-*.x86_64.rpm            # RHEL, Fedora, SUSE
sudo pacman -U hyperview-*-x86_64.pkg.tar.zst        # Arch
sudo apk add --allow-untrusted hyperview_*_x86_64.apk  # Alpine
```

Or build from source (Go 1.27+; no clang needed, the eBPF object is committed):

```sh
make build && sudo make install
```

Then open the dashboard:

```sh
sudo hyperview
```

Press `Enter` on a VM for its details, `a` for alerts, `p` for probe status and `?` for help.
Other platforms, permissions and the systemd service are covered in
[Installation](docs/installation.md).

> **Note:** hyperview needs root (or `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_PTRACE`, `CAP_SYSLOG`)
> for eBPF and the kernel log. Without it, it runs with libvirt and `/proc` data only.

## Usage

```sh
sudo hyperview                                   # interactive UI
sudo hyperview --domain web                      # start filtered on a VM name
sudo hyperview --listen                          # UI plus Prometheus metrics on :9850
sudo hyperview --headless                        # alerts to journald / stdout, no UI
sudo hyperview --headless --listen=127.0.0.1:9100
sudo systemctl enable --now hyperview            # headless service with metrics
```

| Flag | Default | Description |
| --- | --- | --- |
| `--config FILE` | `/etc/hyperview/config.toml` if present | Configuration file |
| `--interval D` | `1s` | Collection interval, for example `500ms` |
| `--headless` | off | No UI; write alert transitions to journald or stdout |
| `--listen[=ADDR]` | off | Serve `/metrics`; `--listen` alone uses `:9850` |
| `--domain NAME` | | Start the UI filtered on a VM name |
| `--log-level L` | `info` | `debug`, `info`, `warn` or `error` |
| `--version` | | Print the version |

Keys, headless output and the configuration file are in the [Usage guide](docs/usage.md).

## Documentation

| Guide | Contents |
| --- | --- |
| [Installation](docs/installation.md) | Requirements, packages, building, permissions, the systemd service |
| [Usage](docs/usage.md) | Flags, the interactive UI and its keys, files |
| [Headless mode](docs/headless.md) | journald records, JSON output, alert transitions, systemd |
| [Prometheus](docs/prometheus.md) | The `/metrics` endpoint and every series it exports |
| [Configuration](docs/configuration.md) | `config.toml`: probes, kernel log, QMP, alert timing, thresholds |
| [Alerts](docs/alerts.md) | How events and conditions work, and every alert rule |
| [Troubleshooting](docs/troubleshooting.md) | Missing metrics, inactive probes, common problems |
| [Architecture](docs/architecture.md) | Data flow, collectors, eBPF portability, the alert engine |

## Contributing

Contributions are welcome: bug reports, new alert rules, hypervisor support, docs.
Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. Notable changes are
listed in [CHANGELOG.md](CHANGELOG.md).

```sh
make vet test    # go vet, gofmt check, tests with the race detector
make build       # static binary in bin/
```

## License

hyperview is free software, released under the
[GNU General Public License v3.0 or later](LICENSE).

The eBPF program declares the `GPL` license string the kernel requires for the helpers it uses.

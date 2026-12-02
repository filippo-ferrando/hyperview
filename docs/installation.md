# Installation

- [Requirements](#requirements)
- [Packages](#packages)
- [Building from source](#building-from-source)
- [Permissions](#permissions)
- [The service](#the-service)

## Requirements

- Linux **5.8 or newer** with BTF: `/sys/kernel/btf/vmlinux` must exist
  (`CONFIG_DEBUG_INFO_BTF=y`, the default on current distributions). This covers Arch,
  Fedora, Debian 11+, Ubuntu 20.10+, RHEL/Alma/Rocky 9 and Proxmox VE 7+.
- **x86_64** (Intel VMX or AMD SVM) or **arm64**.
- The `kvm` module loaded, for the KVM probes. They are skipped otherwise.
- **root**, or the capabilities listed under [Permissions](#permissions), for eBPF, the
  kernel log and other users' hypervisor processes.

Nothing else is needed at runtime: hyperview is a single static binary with the eBPF object
embedded. libvirt is used when it is running, but is not required.

Each probe attaches on its own, so a missing tracepoint (older kernel, other architecture,
`mce` on arm64) disables only the metric it feeds. See
[Troubleshooting](troubleshooting.md#a-probe-is-inactive).

## Packages

Every [release](https://git.fferrando.cc/rdfilippo/hyperview/releases) ships deb, rpm, Arch
and Alpine packages for amd64 and arm64, with a `SHA256SUMS` file. Verify and install:

```sh
sha256sum --check --ignore-missing SHA256SUMS

sudo dpkg -i hyperview_*_amd64.deb                     # Debian, Ubuntu, Proxmox
sudo dnf install ./hyperview-*.x86_64.rpm              # RHEL, Fedora, SUSE
sudo pacman -U hyperview-*-x86_64.pkg.tar.zst          # Arch
sudo apk add --allow-untrusted hyperview_*_x86_64.apk  # Alpine
```

The packages install:

| Path | Contents |
| --- | --- |
| `/usr/bin/hyperview` | the binary |
| `/etc/hyperview/config.toml` | the [configuration](configuration.md), every key commented out (kept on upgrade) |
| `/usr/lib/systemd/system/hyperview.service` | the systemd unit (deb, rpm, Arch) |
| `/etc/init.d/hyperview` | the OpenRC script (Alpine) |

The service is installed but not enabled. See [The service](#the-service).

To build the same packages yourself, run `make package`. They land in `dist/`.

## Building from source

You need Go 1.27 or newer. The eBPF object is generated and committed, so a normal build does
not need clang.

```sh
git clone https://git.fferrando.cc/rdfilippo/hyperview.git
cd hyperview
make build             # static binary in bin/hyperview
sudo make install      # /usr/bin/hyperview, the systemd unit and /etc/hyperview/config.toml
```

`make install` honors `PREFIX` (default `/usr`) and `DESTDIR`, and never overwrites an
existing `/etc/hyperview/config.toml`.

Other targets:

```sh
make build-all         # bin/hyperview-amd64 and bin/hyperview-arm64
make package           # deb, rpm, Arch and Alpine packages in dist/
```

Changing the eBPF source in `internal/bpf/src/` needs clang, llvm and the libbpf headers to
regenerate the object with `make bpf`. See [CONTRIBUTING.md](../CONTRIBUTING.md).

## Permissions

Run hyperview as root for the full picture. The capabilities it uses are:

| Capability | Used for |
| --- | --- |
| `CAP_BPF`, `CAP_PERFMON` | loading and attaching the eBPF probes |
| `CAP_SYS_PTRACE` | reading `/proc/<pid>` of hypervisors owned by other users |
| `CAP_SYSLOG` | following `/dev/kmsg` |

Without them hyperview still runs, with libvirt and `/proc` data only: no KVM exits, no
run-queue latency, no block latency, no kernel log alerts. The status view (`p`) shows which
sources are active.

Kernels in lockdown `confidentiality` mode block eBPF tracing for everyone, root included;
hyperview then runs without it.

## The service

The service runs `hyperview --headless --listen`: alerts go to journald, and Prometheus
metrics are served on `:9850`.

```sh
sudo systemctl enable --now hyperview     # systemd
sudo rc-update add hyperview && sudo rc-service hyperview start   # OpenRC
```

The systemd unit runs as root with a restricted capability set, a read-only view of the
system and no new privileges. See [Headless mode](headless.md) for what it writes and how to
query it.

# Usage

- [Run modes](#run-modes)
- [Flags](#flags)
- [The interactive UI](#the-interactive-ui)
- [Keys](#keys)
- [Files](#files)

## Run modes

```sh
sudo hyperview                                   # interactive UI
sudo hyperview --listen                          # UI plus Prometheus metrics on :9850
sudo hyperview --headless                        # alerts to journald / stdout, no UI
sudo hyperview --headless --listen=127.0.0.1:9100
```

| Mode | What it does |
| --- | --- |
| Interactive (default) | Full-screen terminal UI: dashboard, per-VM details, alerts, probe status. |
| `--headless` | No UI. Every alert transition is written to journald, or as a JSON line on stdout. See [Headless mode](headless.md). |
| `--listen` | Serves Prometheus metrics on `/metrics`, with or without the UI. See [Prometheus](prometheus.md). |

Stop hyperview with `q` on the dashboard, <kbd>Ctrl</kbd>+<kbd>C</kbd>, or `SIGTERM` in
headless mode. The eBPF probes are detached on exit.

## Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--config FILE` | `/etc/hyperview/config.toml` if present | TOML [configuration file](configuration.md) |
| `--interval D` | `1s` | Collection and refresh interval, for example `500ms`; overrides the config file |
| `--headless` | off | Run without the UI and write alert transitions to journald or stdout |
| `--listen[=ADDR]` | off | Serve `/metrics`; `--listen` alone uses `:9850`; overrides the config file |
| `--domain NAME` | | Start the UI filtered on a VM name |
| `--log-level L` | `info` | `debug`, `info`, `warn` or `error`; overrides the config file |
| `--version` | | Print the version and exit |

Flags override the matching keys in the configuration file.

## The interactive UI

The **dashboard** has three parts:

- the **host summary**: CPU and memory history, load, swap, pressure, disk latency and the
  status of each data source;
- the **VM table**: one row per guest with its source (libvirt, QEMU, Firecracker, …), state,
  CPU, memory, network, disk and active alerts;
- the **most recent alerts**.

`Enter` on a VM opens its **detail view**, with tabs for overview, CPU (per vCPU, with
run-queue latency), memory, network, disk, KVM (exits by reason, userspace exits, injected
events, halt polling), alerts and migration.

Other screens:

- **Alerts** (`a`): active and past alerts with all their details. `f` cycles the minimum
  severity shown.
- **Status** (`p`): every eBPF probe and data source, whether it is active, and why not.
- **Log** (`L`): hyperview's own log.

The layout adapts to the terminal size down to about 60 columns. Narrow terminals hide the
least important columns first, and charts, grids and the footer shrink to fit.

## Keys

| Key | Action |
| --- | --- |
| `↑` `↓` / `j` `k` | Move |
| `PgUp` `PgDn` / <kbd>Ctrl</kbd>+`u` `d` | Page up / down |
| `g` `G` / `Home` `End` | First / last |
| `Enter` / `→` / `l` | Open the selected VM |
| `←` `→` / `h` `l` / `Tab` / `1`–`9` | Switch detail tab |
| `Esc` / `q` | Back (`q` quits from the dashboard) |
| `/` | Filter VMs by name or source (`Enter` keeps it, `Esc` clears it) |
| `s` | Cycle the sort column: name, cpu, mem, net, disk, alerts |
| `r` | Reverse the sort order |
| `a` | All alerts with details |
| `f` | In the alerts view: minimum severity |
| `p` | Probe and data source status |
| `L` | Internal log |
| `?` | Help |
| <kbd>Ctrl</kbd>+<kbd>C</kbd> | Quit |

## Files

| Path | Purpose |
| --- | --- |
| `/etc/hyperview/config.toml` | Configuration, read when present. See [Configuration](configuration.md). |
| `~/.local/share/hyperview/hyperview.log` | UI mode log. Under `sudo` this is usually root's home, `/root/.local/share/hyperview/`. |

In headless mode hyperview logs to stderr, which ends up in journald under systemd.

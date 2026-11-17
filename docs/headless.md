# Headless mode

- [Running headless](#running-headless)
- [Alert transitions](#alert-transitions)
- [journald](#journald)
- [JSON lines](#json-lines)
- [The service](#the-service)

## Running headless

```sh
sudo hyperview --headless                         # alerts only
sudo hyperview --headless --listen                # alerts plus Prometheus metrics on :9850
sudo hyperview --headless --listen=127.0.0.1:9100
```

Without the UI, hyperview collects and evaluates alerts exactly as it does interactively,
and writes every alert transition out. Where it writes depends on how it was started:

| Started from | Alerts go to | hyperview's own log goes to |
| --- | --- | --- |
| systemd (stdout or stderr is the journal) | structured journald records | stderr, with `<N>` priority prefixes journald understands |
| anywhere else | one JSON object per line on stdout | stderr, as text |

hyperview detects the journal through `JOURNAL_STREAM`, as described in `systemd.exec(5)`.

## Alert transitions

| Transition | When |
| --- | --- |
| `raised` | A new alert: an event happened, or a condition held long enough to fire |
| `escalated` | An active condition changed severity (up or down) |
| `resolved` | A condition stayed below its clear threshold long enough |
| `summary` | An event repeated within its deduplication window; written when the window closes, with the total count |

Individual repeats are not written: they are folded into the `summary`. How events,
conditions and their timings work is described in [Alerts](alerts.md).

## journald

Each transition is one structured record with `SYSLOG_IDENTIFIER=hyperview` and a priority
matching the severity:

| Severity | `PRIORITY` |
| --- | --- |
| critical | 2 (crit) |
| warning | 4 (warning) |
| info | 6 (info) |
| any, on `resolved` | 5 (notice) |

Fields:

| Field | Contents |
| --- | --- |
| `MESSAGE` | `<transition>: <alert>`, with `(×N)` for repeated events |
| `HYPERVIEW_TRANSITION` | `raised`, `escalated`, `resolved` or `summary` |
| `HYPERVIEW_ALERT_ID` | numeric ID, stable for the life of the alert |
| `HYPERVIEW_RULE` | rule ID, for example `vm.signal` (see [Alerts](alerts.md#rules)) |
| `HYPERVIEW_SEVERITY` | `info`, `warning` or `critical` |
| `HYPERVIEW_CATEGORY` | `kvm`, `sched`, `memory`, `io`, `net`, `hardware`, `lifecycle` or `kernel` |
| `HYPERVIEW_KIND` | `event` or `condition` |
| `HYPERVIEW_SOURCE` | where it came from: `ebpf`, `kmsg` or `metrics` |
| `HYPERVIEW_COUNT` | occurrences |
| `HYPERVIEW_DOMAIN`, `HYPERVIEW_DOMAIN_ID` | the VM, when the alert concerns one |
| `HYPERVIEW_SUBJECT` | what inside it: a vCPU, a disk, an interface, a thread |
| `HYPERVIEW_VALUE` | the sampled value, for conditions |

Some queries:

```sh
journalctl -u hyperview -f                           # follow
journalctl -u hyperview -p crit                      # critical only
journalctl -u hyperview HYPERVIEW_SEVERITY=critical
journalctl -u hyperview HYPERVIEW_DOMAIN=web01 --since today
journalctl -u hyperview HYPERVIEW_RULE=kvm.exit_storm -o json-pretty
```

## JSON lines

Outside systemd, each transition is one JSON object on stdout:

```json
{"time":"…","transition":"raised","id":3,"rule":"vm.signal","kind":"event","severity":"critical","category":"lifecycle","domain":"web01","subject":"tid 4312","message":"hypervisor received SIGSEGV (crash)","source":"ebpf","count":1,"active":false,…}
```

This is easy to pipe into `jq` or a log shipper:

```sh
sudo hyperview --headless | jq -c 'select(.severity == "critical")'
```

## The service

The packages ship a systemd unit and, on Alpine, an OpenRC script. Both run
`hyperview --headless --listen`.

```sh
sudo systemctl enable --now hyperview
```

The systemd unit runs as root, but limits itself to the capabilities hyperview can use
(`CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_ADMIN`, `CAP_SYS_PTRACE`, `CAP_SYSLOG`,
`CAP_DAC_READ_SEARCH`, `CAP_SYS_RESOURCE`), with `NoNewPrivileges`, `ProtectSystem=strict`,
`ProtectHome` and the other `Protect*` options. `PrivateDevices`, `ProtectKernelLogs` and
`PrivateNetwork` are left off on purpose: they would hide `/dev/kmsg` and the hypervisors' tap
devices.

To change the arguments, use a drop-in:

```sh
sudo systemctl edit hyperview
```

```ini
[Service]
ExecStart=
ExecStart=/usr/bin/hyperview --headless --listen=127.0.0.1:9850
```

With OpenRC, set `HYPERVIEW_ARGS` in `/etc/conf.d/hyperview`; its output goes to
`/var/log/hyperview.log`.

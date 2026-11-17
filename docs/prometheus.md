# Prometheus

- [The endpoint](#the-endpoint)
- [Labels](#labels)
- [Metrics](#metrics)
- [Scrape configuration](#scrape-configuration)

## The endpoint

`--listen` serves Prometheus metrics on `/metrics`, with or without the UI:

```sh
sudo hyperview --listen                           # UI plus metrics on :9850
sudo hyperview --headless --listen=127.0.0.1:9100
curl -s localhost:9850/metrics | grep ^hyperview_vm_cpu
```

The address can also be set with `listen` in the [configuration file](configuration.md); the
flag wins. The packaged service listens on `:9850`.

Metrics are built from hyperview's current state at scrape time, so scraping does not add
collection work.

## Labels

Every series is prefixed `hyperview_`. VM series carry:

| Label | Contents |
| --- | --- |
| `domain` | VM name |
| `id` | a unique ID, so unmanaged VMs without a UUID never collide |
| `source` | `libvirt`, `qemu`, `firecracker`, `cloud-hypervisor` or `kvm` (other KVM userspaces) |

## Metrics

Rates (`*_per_second`, `*_iops`) are computed by hyperview over its collection interval and
exported as gauges. `*_total` series are counters.

### Host

| Metric | Labels |
| --- | --- |
| `host_cpu_usage_percent`, `host_load1`, `host_cpus`, `host_uptime_seconds` | |
| `host_memory_bytes` | `kind` (total, available, swap_total, swap_free) |
| `host_pressure_avg10_percent` | `resource`, `kind` |
| `host_disk_iops`, `host_disk_request_latency_seconds`, `host_disk_errors_total` | `device` (, `stat`) |

### VMs

| Metric | Labels |
| --- | --- |
| `vm_info` | `uuid`, `pid`, `state`, `reason` |
| `vm_running`, `vm_vcpus`, `vm_cpu_usage_percent` | |
| `vm_memory_bytes` | `kind` (max, balloon, guest_available, guest_usable, guest_unused, host_rss) |
| `vm_guest_swap_bytes_per_second`, `vm_host_page_faults_per_second`, `vm_hugetlb_failures_total` | |
| `vm_network_bytes_per_second`, `vm_network_packets_per_second`, `vm_network_errors_total`, `vm_network_drops_total` | `interface`, `direction` |
| `vm_network_kernel_drops_per_second` | `interface`, `reason` |
| `vm_disk_bytes_per_second`, `vm_disk_iops`, `vm_disk_errors_total` | `device` (, `direction`) |
| `vm_block_latency_seconds` | `stat` |
| `vm_migration_*` | |

### KVM and vCPUs

| Metric | Labels |
| --- | --- |
| `vm_kvm_exits_per_second`, `vm_kvm_userspace_exits_per_second` | `reason` |
| `vm_kvm_events_per_second` | `event` |
| `vm_kvm_emulation_failures_total` | |
| `vcpu_cpu_usage_percent`, `vcpu_kvm_exits_per_second`, `vcpu_runqueue_latency_seconds` | `vcpu` (, `stat`) |

### hyperview itself

| Metric | Labels |
| --- | --- |
| `alerts_active`, `alerts_raised_total` | `severity`, `category`, `rule` |
| `ebpf_enabled`, `kmsg_following` | |
| `probe_attached` | `feature`, `probe`, `state` |
| `build_info` | `version` |

`probe_attached` is the quickest way to notice a probe that stopped working after a kernel
upgrade. See [Troubleshooting](troubleshooting.md#a-probe-is-inactive).

## Scrape configuration

```yaml
scrape_configs:
  - job_name: hyperview
    static_configs:
      - targets: ["kvm-host-1:9850", "kvm-host-2:9850"]
```

Some useful queries:

```promql
# vCPUs waiting longest for a host CPU
topk(10, hyperview_vcpu_runqueue_latency_seconds{stat="p99"})

# VMs exiting to the hypervisor the most
topk(5, sum by (domain) (hyperview_vm_kvm_exits_per_second))

# active critical alerts per host
sum by (instance) (hyperview_alerts_active{severity="critical"})
```

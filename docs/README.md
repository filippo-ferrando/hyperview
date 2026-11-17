<p align="center">
  <img src="assets/header.jpg" alt="hyperview" width="480">
</p>

# hyperview documentation

hyperview is a terminal monitor for KVM virtual machines on Linux, instrumented with eBPF.
These pages go into more detail than the [project README](../README.md).

## Getting started

- **[Installation](installation.md)**: requirements, packages, building from source,
  permissions and capabilities, the systemd service.
- **[Usage](usage.md)**: flags, the interactive UI and its keys, files.

## Guides

- **[Headless mode](headless.md)**: journald records, JSON lines, alert transitions, running
  under systemd or OpenRC.
- **[Prometheus](prometheus.md)**: the `/metrics` endpoint and every series it exports.
- **[Configuration](configuration.md)**: `config.toml` keys for probes, the kernel log, QMP,
  alert timing and thresholds.
- **[Troubleshooting](troubleshooting.md)**: missing metrics, inactive probes, common problems.

## Reference

- **[Alerts](alerts.md)**: events and conditions, severities, and every alert rule.
- **[Architecture](architecture.md)**: data flow, collectors, eBPF portability, the alert
  engine and the outputs.

## Project

- [Contributing](../CONTRIBUTING.md)
- [Changelog](../CHANGELOG.md)
- [License (GPL-3.0-or-later)](../LICENSE)

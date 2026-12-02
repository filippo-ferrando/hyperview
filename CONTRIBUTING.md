# Contributing to hyperview

Thanks for your interest in hyperview! Bug reports, fixes, new alert rules, support for more
hypervisors and documentation improvements are all welcome.

## Reporting bugs

Include:

- the hyperview version (`hyperview --version`),
- your distribution, kernel version (`uname -r`) and architecture,
- the hypervisor (libvirt, Proxmox, plain QEMU, Firecracker, …) and its version,
- the status view (`p`) and hyperview's log (`L`, or `journalctl -u hyperview`), ideally with
  `--log-level debug`,
- for a wrong or missing alert, the kernel log lines or metric values involved.

See also [Troubleshooting](docs/troubleshooting.md).

## Development setup

You need Go 1.27 or newer. The eBPF object is committed, so building and testing need only Go.

```sh
make build       # static binary in bin/hyperview
make build-all   # bin/hyperview-amd64, bin/hyperview-arm64
make test        # tests with the race detector
make vet         # go vet + gofmt check
make lint        # vet, then golangci-lint when installed
make package     # deb, rpm, Arch and Alpine packages in dist/
```

Most of hyperview runs without a KVM host: collectors, decoders, the alert engine, the kernel
log classifier and the UI are tested with fixtures. `internal/tui/render_test.go` renders every
screen at several terminal sizes and fails if anything overflows.

### The eBPF program

The program lives in `internal/bpf/src/`. After changing it, regenerate the object and Go
bindings with clang, llvm and the libbpf headers installed:

```sh
make bpf         # go generate ./internal/bpf
make check-bpf   # fails if the committed object does not match the source
```

Commit the regenerated `internal/bpf/hyperview_bpfel.o` with the source. One little-endian
object serves both amd64 and arm64. Keep it portable: access kernel structures through CO-RE,
read tracepoint field offsets from tracefs, and let each probe fail on its own. See
[eBPF portability](docs/architecture.md#portability).

## Pull requests

- Run `make vet test` before pushing. It must pass cleanly.
- Keep changes focused: one feature or fix per pull request.
- Use [conventional commit](https://www.conventionalcommits.org/) subjects (`feat:`, `fix:`,
  `docs:`, …). Release notes and the changelog are built from them.
- Add tests for new collectors, decoders and alert rules.
- Update the docs in `docs/` and the README when you change behavior, flags, metrics,
  configuration keys or alert rules.

## Code guidelines

- hyperview only observes. It never changes the state of a VM, a hypervisor or the host.
- A missing data source or probe degrades one metric, never the whole program.
- Comments explain *why*. Exported identifiers have doc comments.

## Releases

Pushing a `v*` tag runs `.forgejo/workflows/release.yml`: it tests, builds the packages for
every architecture, publishes a release whose body is `scripts/release-notes.sh <tag>`, and
then commits the regenerated `CHANGELOG.md` (`scripts/changelog.sh`) to `main`.

## License

By contributing, you agree that your contributions are licensed under the
[GPL-3.0-or-later](LICENSE), like the rest of hyperview.

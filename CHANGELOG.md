# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and this project adheres to
semantic versioning.

## [1.0.0] - 2026-07-31

Initial release.

### Added
- `capture` mode: snapshot the watched state of each host into a baseline
  (JSON), keyed by host.
- `check` mode: snapshot current state, diff each host against its baseline, and
  write a drift report (JSON + Excel) showing was/now for every change.
- Self-capture baseline is primary; `--golden` compares every host against a
  single reference snapshot (`--golden-host` to pick it from a multi-host
  baseline).
- Watched categories, selectable with `--watch` (default all): sshd effective
  config (`sshd -T`, so drop-in precedence is reflected), a curated set of
  hardening sysctl keys, mode/owner/group/sha256 of security-relevant /etc
  files, installed package names, listening TCP/UDP ports, users, and groups.
- `report` mode: re-render an existing drift report to Excel with no SSH.
- Read-only on targets. The collector degrades gracefully when a tool
  (sshd, ss, rpm) is absent, emitting an empty category rather than failing.
- Shared `ssh_exec.py` transport and `xlsx_safe.py` Excel safety layer from the
  linux-audit family. Test suite and GitHub Actions CI on Python 3.9-3.12.

# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and this project adheres to
semantic versioning.

## [1.1.0] - 2026-12-30

### Fixed
- `capture` no longer replaces a good baseline when hosts fail: they keep their
  previous snapshot, nothing is written when no host answers, the write is
  atomic, and the old file stays as `<baseline>.previous`.
- sshd options that appear more than once (`port`, `allowusers`, `listenaddress`)
  are compared with all their values, not just the last one.
- Files in `/etc/sudoers.d` are watched.
- Ports are compared with the address they listen on.
- A category or file that could not be read is reported as not checked instead of
  being compared as empty. An interrupted collection is a failed host.
- `capture --watch` limits what is stored, and `check` follows it.
- Control characters from a host no longer stop the Excel report, and are not
  sent to the terminal. Long values are no longer cut in the report.
- `--golden` ignores the content of the password files and the hosts' own IP
  addresses. `--golden-host` alone turns it on.
- A host is found in the baseline when only its user or port changed in the host
  list. Hosts listed twice are used once. An empty `--watch` is refused.
- Expected errors print one line instead of a traceback, and the ssh error shown
  is the cause, not the first warning.
- `--ssh-opt` overrides the built-in ssh options. `[address]:port` works for
  IPv6 in the host list. Names that ssh would read as options are refused.
- `xlsx_safe.py verify` also sees formulas with attributes.

### Changed
- Exit codes: 1 for drift, 2 for errors, 3 when something was not checked.
- The report names hosts as in the host list; the name a machine reports has its
  own column. Summary lists failed hosts too.
- Baselines and reports are created with mode 0600.

A baseline from 1.0 still works and gives no false drift, but the new detail is
compared only after a new `capture`.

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

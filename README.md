# linux-drift

Configuration drift detection for a RHEL 9 fleet. Capture a baseline of the
state you care about, then check later runs against it and report what moved.
Output is a formatted Excel report and a JSON drift report.

Read-only. It writes local baseline and report files and never changes the
configuration of a target. (With password sudo the collector script itself is
staged in a private file in `/dev/shm`, or `/tmp`, and removed afterwards.) Remediation is [linux-harden](https://github.com/vikozs/linux-harden)'s
job. This is the "has anything moved since we hardened it" tool.

Part of a family with [linux-audit](https://github.com/vikozs/linux-audit),
linux-harden, [linux-diskspace](https://github.com/vikozs/linux-diskspace),
[linux-patch](https://github.com/vikozs/linux-patch),
[linux-certs](https://github.com/vikozs/linux-certs), and
[linux-users](https://github.com/vikozs/linux-users). It shares their transport
(`ssh_exec.py`) and Excel safety layer (`xlsx_safe.py`).

## What it watches

Choose categories with `--watch` (default all):

- **sshd**: effective sshd config from `sshd -T`, so drop-in precedence in
  `sshd_config.d` is reflected, not just the main file. Options that may appear
  more than once (`port`, `allowusers`) are kept with all their values.
- **sysctl**: a curated set of hardening-relevant kernel parameters (curated to
  avoid volatile counters).
- **files**: mode, owner, group, and SHA-256 of security-relevant `/etc` files
  (passwd, shadow, group, gshadow, login.defs, sudoers and `sudoers.d`,
  sshd_config and its drop-ins, crontab, hosts). Contents are never collected,
  only the hash.
- **packages**: installed package names. Add and remove are drift; version
  changes are linux-patch's domain.
- **ports**: listening TCP/UDP ports with the address they listen on, so a
  service that moves from 127.0.0.1 to all addresses is drift.
- **users** / **groups**: name to id maps.

What could not be read (a missing tool, `sshd -T` that fails, a file without
permission) is listed as not checked. It is never compared as if it were empty.

## Baseline model

Self-capture is primary: `capture` stores one snapshot per host, and `check`
diffs each host against its own baseline. `--golden` instead compares every host
against a single reference snapshot, for fleets that should be uniform. There the
content of `/etc/shadow` and `/etc/gshadow` and the host's own IP addresses are
left out, because they differ between hosts that are configured the same. This
keeps linux-audit untouched and makes drift self-contained.

A new `capture` replaces the baseline and keeps the old file as
`<baseline>.previous`. A host that does not answer keeps its previous snapshot,
and when no host answers nothing is written. `check` finds a host by its entry in
the host list, or by its name alone when only the user or port changed.

## Requirements

- Python 3.9+ and `openpyxl` on the machine you run it from.
- `sshpass` on that machine if you use password SSH login.
- RHEL 9 targets. Sudo is used to read `sshd -T` and root-owned files. If a tool
  is missing on a host (`sshd`, `ss`, `rpm`), that category is reported as not
  checked and the others go on.

```
pip install -r requirements.txt
```

## Usage

Capture a baseline right after hardening:

```
python3 linux_drift.py capture -H hosts.txt -u local.user \
    --ask-ssh-pass --sudo-pass-same-as-ssh -o drift_baseline.json
```

Later, check for drift and write a report:

```
python3 linux_drift.py check -H hosts.txt -u local.user \
    --ask-ssh-pass --sudo-pass-same-as-ssh --baseline drift_baseline.json
```

Hold the whole fleet to one golden host's configuration:

```
python3 linux_drift.py check -H hosts.txt -u local.user --ask-ssh-pass \
    --sudo-pass-same-as-ssh --baseline drift_baseline.json \
    --golden --golden-host web01.hostname.loc
```

Watch only a subset. Given to `capture`, `--watch` limits what is stored, and
`check` then uses the same categories unless told otherwise:

```
python3 linux_drift.py check -H hosts.txt --baseline drift_baseline.json \
    --watch sshd,sysctl,files
```

Re-render an existing report to Excel without touching the fleet:

```
python3 linux_drift.py report --report drift_report.json -o report.xlsx
```

Passwords travel via stdin or the `SSHPASS` env var, never on the command line.

## Output

`drift_report.xlsx` sheets:

- Summary: per host in your list, failed hosts first, the name the machine
  reports, drift item count, package and port change counts, how much was not
  checked, whether a baseline existed.
- Drifted Items: every sshd/sysctl/file/user/group change, with was and now.
- Package Changes: packages added or removed since the baseline.
- Port Changes: ports opened or closed.
- Not Checked: categories and files that could not be compared, with the reason.
- Errors: unreachable hosts, and hosts with no baseline.
- About: tool version, build stamp, mode, watched categories, totals.

`drift_report.json` is the same data. The baseline is a separate JSON keyed by
host. All files are created readable by you only (mode 0600).

Exit codes:

| Code | Meaning |
|------|---------|
| 0 | everything was checked, no drift (or: everything was captured) |
| 1 | everything was checked, drift found |
| 2 | bad command line, unreadable input or output file |
| 3 | a host failed, has no baseline, or was not fully checked; there may be drift as well |

## Development

```
pip install -r requirements.txt pytest
pytest -q
```

Snapshot building and diffing are pure functions. Fixtures include a baseline
and a current snapshot that differ in every category, and the other tests run the
whole tool, collector included, against stub hosts.

## License

MIT. See [LICENSE](LICENSE).

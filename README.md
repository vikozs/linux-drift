# linux-drift

Configuration drift detection for a RHEL 9 fleet. Capture a baseline of the
state you care about, then check later runs against it and report what moved.
Output is a formatted Excel report and a JSON drift report.

Read-only. The only things it writes are local baseline and report files; it
never changes a target. Remediation is [linux-harden](https://github.com/vikozs/linux-harden)'s
job. This is the "has anything moved since we hardened it" tool.

Part of a family with [linux-audit](https://github.com/vikozs/linux-audit),
linux-harden, [linux-diskspace](https://github.com/vikozs/linux-diskspace),
[linux-patch](https://github.com/vikozs/linux-patch),
[linux-certs](https://github.com/vikozs/linux-certs), and
[linux-users](https://github.com/vikozs/linux-users). It shares their transport
(`ssh_exec.py`) and Excel safety layer (`xlsx_safe.py`).

## What it watches

Choose categories with `--watch` (default all):

- **sshd** — effective sshd config from `sshd -T`, so drop-in precedence in
  `sshd_config.d` is reflected, not just the main file.
- **sysctl** — a curated set of hardening-relevant kernel parameters (curated to
  avoid volatile counters).
- **files** — mode, owner, group, and SHA-256 of security-relevant `/etc` files
  (passwd, shadow, group, login.defs, sudoers, sshd_config and its drop-ins,
  crontab, hosts). Contents are never collected, only the hash.
- **packages** — installed package names. Add and remove are drift; version
  changes are linux-patch's domain.
- **ports** — listening TCP/UDP ports.
- **users** / **groups** — name to id maps.

## Baseline model

Self-capture is primary: `capture` stores one snapshot per host, and `check`
diffs each host against its own baseline. `--golden` instead compares every host
against a single reference snapshot, for fleets that should be uniform. This
keeps linux-audit untouched and makes drift self-contained.

## Requirements

- Python 3.9+ and `openpyxl` on the machine you run it from.
- `sshpass` on that machine if you use password SSH login.
- RHEL 9 targets. Sudo is used to read `sshd -T` and root-owned files. If a tool
  is missing on a host (`sshd`, `ss`, `rpm`), that category is simply empty
  rather than an error.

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

Watch only a subset:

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

- Summary: per host, drift item count, package and port change counts, whether a
  baseline existed.
- Drifted Items: every sshd/sysctl/file/user/group change, with was and now.
- Package Changes: packages added or removed since the baseline.
- Port Changes: ports opened or closed.
- Errors: unreachable hosts, and hosts with no baseline.
- About: tool version, build stamp, mode, watched categories, totals.

`drift_report.json` is the same data. The baseline is a separate JSON keyed by
host.

## Development

```
pip install -r requirements.txt pytest
pytest -q
```

Snapshot building and diffing are pure functions. Fixtures include a baseline
and a current snapshot that differ in every category, so the diff is exercised
end to end.

## License

MIT. See [LICENSE](LICENSE).

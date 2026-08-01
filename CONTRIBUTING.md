# Contributing

Bug reports and pull requests are welcome.

- Keep `ssh_exec.py` and `xlsx_safe.py` in sync with the rest of the family.
- The collector is read-only and must stay that way. Snapshot building and
  diffing are pure functions; add a fixture under `tests/fixtures/` for any new
  category or output shape rather than testing over SSH.
- Watched sysctl keys and files are curated to avoid volatile values (counters,
  DHCP-managed files). Keep new additions stable.
- Run `pytest -q` before opening a PR. CI runs on Python 3.9 through 3.12.
- Plain, direct writing in docs and messages.

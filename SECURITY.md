# Security

## Reporting

Report vulnerabilities privately through GitHub Security Advisories on this
repository. Please do not disclose details publicly until a fix is released.

## Handling of credentials and run artifacts

- SSH and sudo passwords are passed over stdin or the `SSHPASS` environment
  variable, never as command-line arguments.
- The collector is read-only. Sudo is used only to read root-owned state
  (`sshd -T`, shadow-adjacent files). No configuration is ever modified. With password
  sudo the script itself is staged in a 0600 file in `/dev/shm` (or `/tmp`) and
  removed afterwards.
- File state is recorded as a SHA-256 hash plus mode/owner/group. File contents
  are not collected.
- Baselines and reports describe your configuration and can reveal hardening
  gaps (for example, drift away from a secure sshd setting). They are
  created with mode 0600 and gitignored. Do not commit them.
- Values written into the Excel report are neutralised against spreadsheet
  formula injection.

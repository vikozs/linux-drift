#!/usr/bin/env python3
"""
linux_drift.py — configuration drift detection for a RHEL 9 fleet.

Seventh tool in the family (linux-audit, linux-harden, linux-diskspace,
linux-patch, linux-certs, linux-users). Reuses ssh_exec.py and xlsx_safe.py.

Turns a point-in-time audit into ongoing monitoring: capture a baseline of the
state you care about, then check later runs against it and report what moved.

Report-only. The only things it writes are local baseline and report files; it
never changes a target.

    capture   Snapshot the watched state of each host into a baseline (JSON),
              keyed by host.

    check     Snapshot current state, diff each host against its baseline, and
              write a drift report (JSON + xlsx).

    report    Re-render an existing drift report to xlsx (no SSH).

Baseline model
--------------
Self-capture is primary: `capture` stores one snapshot per host, and `check`
diffs each host against its own baseline. `--golden` instead compares every
host against a single reference snapshot, for fleets that should be uniform.

Watched state (choose with --watch, default all):
  sshd      effective sshd config (sshd -T, so drop-in precedence is honoured)
  sysctl    a curated set of hardening-relevant kernel parameters
  files     mode/owner/group/sha256 of security-relevant /etc files
  packages  installed package names (add/remove; version drift is linux-patch)
  ports     listening TCP/UDP ports
  users     account name -> uid
  groups    group name -> gid
"""

import argparse
import datetime as _dt
import json
import re
import sys

from ssh_exec import SSHConfig, parse_hosts, run_fleet

__version__ = "1.0.0"
BUILD = "2026-07-31.initial"

BASELINE_SCHEMA = "linux-drift.baseline"
REPORT_SCHEMA = "linux-drift.report"
SCHEMA_VERSION = "1.0"

CATEGORIES = ["sshd", "sysctl", "files", "packages", "ports", "users", "groups"]
DICT_CATEGORIES = {"sshd", "sysctl", "files", "users", "groups"}
SET_CATEGORIES = {"packages", "ports"}

SYSCTL_KEYS = [
    "net.ipv4.ip_forward",
    "net.ipv4.conf.all.rp_filter",
    "net.ipv4.conf.all.accept_redirects",
    "net.ipv4.conf.all.send_redirects",
    "net.ipv4.conf.all.accept_source_route",
    "net.ipv4.conf.all.log_martians",
    "net.ipv4.conf.default.accept_redirects",
    "net.ipv4.conf.default.accept_source_route",
    "net.ipv4.icmp_echo_ignore_broadcasts",
    "net.ipv4.tcp_syncookies",
    "net.ipv6.conf.all.disable_ipv6",
    "net.ipv6.conf.all.accept_redirects",
    "net.ipv6.conf.all.accept_source_route",
    "kernel.randomize_va_space",
    "kernel.kptr_restrict",
    "kernel.dmesg_restrict",
    "fs.suid_dumpable",
    "fs.protected_hardlinks",
    "fs.protected_symlinks",
]

WATCH_FILES = [
    "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow",
    "/etc/login.defs", "/etc/sudoers", "/etc/ssh/sshd_config",
    "/etc/crontab", "/etc/hosts",
]


# ---------------------------------------------------------------------------
# Remote collector
# ---------------------------------------------------------------------------

def build_collect_script():
    sysctl = " ".join(SYSCTL_KEYS)
    files = " ".join(WATCH_FILES)
    tmpl = r"""
set -u
SSHD="$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd)"
echo "===FACTS==="
echo "hostname=$(hostname -f 2>/dev/null || hostname)"
echo "distro=$( (. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME") || echo unknown)"

echo "===SSHD==="
if [ -x "$SSHD" ]; then "$SSHD" -T 2>/dev/null | sort; fi

echo "===SYSCTL==="
for k in __SYSCTL__; do
  v="$(sysctl -n "$k" 2>/dev/null)" || continue
  printf '%s = %s\n' "$k" "$v"
done

echo "===FILES==="
for f in __FILES__ /etc/ssh/sshd_config.d/*.conf; do
  [ -f "$f" ] || continue
  meta="$(stat -c '%a|%U|%G' "$f" 2>/dev/null)" || continue
  h="$(sha256sum "$f" 2>/dev/null | awk '{print $1}')"
  echo "$f|$meta|$h"
done

echo "===PACKAGES==="
if command -v rpm >/dev/null 2>&1; then rpm -qa --qf '%{NAME}\n' 2>/dev/null
elif command -v dpkg-query >/dev/null 2>&1; then dpkg-query -W -f '${Package}\n' 2>/dev/null
fi | sort -u

echo "===PORTS==="
if command -v ss >/dev/null 2>&1; then
  ss -H -lntu 2>/dev/null | awk '{n=$1; split($5,a,":"); print n"/"a[length(a)]}' | sort -u
fi

echo "===USERS==="
getent passwd | awk -F: '{print $1":"$3}' | sort

echo "===GROUPS==="
getent group | awk -F: '{print $1":"$3}' | sort
echo "===END==="
"""
    return tmpl.replace("__SYSCTL__", sysctl).replace("__FILES__", files)


# ---------------------------------------------------------------------------
# Parsing / snapshot (pure)
# ---------------------------------------------------------------------------

def split_sections(stdout):
    out, cur = {}, None
    for line in stdout.splitlines():
        s = line.strip()
        m = re.match(r"^===([A-Z]+)===$", s)
        if m:
            cur = None if m.group(1) == "END" else m.group(1)
            if cur:
                out.setdefault(cur, [])
            continue
        if cur is not None:
            out[cur].append(line)
    return out


def _kv_space(lines):
    """'key value...' -> {key: value}. First token is the key."""
    d = {}
    for line in lines:
        line = line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        d[parts[0]] = parts[1] if len(parts) > 1 else ""
    return d


def _kv_equals(lines):
    """'key = value' -> {key: value}."""
    d = {}
    for line in lines:
        if "=" in line:
            k, v = line.split("=", 1)
            d[k.strip()] = v.strip()
    return d


def _kv_colon(lines):
    """'name:number' -> {name: number}."""
    d = {}
    for line in lines:
        line = line.strip()
        if ":" in line:
            k, v = line.rsplit(":", 1)
            d[k] = v
    return d


def _files(lines):
    d = {}
    for line in lines:
        parts = line.split("|")
        if len(parts) == 5:
            path, mode, owner, group, sha = parts
            d[path] = "%s|%s|%s|%s" % (mode, owner, group, sha)
    return d


def build_snapshot(sections):
    return {
        "sshd": _kv_space(sections.get("SSHD", [])),
        "sysctl": _kv_equals(sections.get("SYSCTL", [])),
        "files": _files(sections.get("FILES", [])),
        "packages": sorted(set(l.strip() for l in sections.get("PACKAGES", []) if l.strip())),
        "ports": sorted(set(l.strip() for l in sections.get("PORTS", []) if l.strip())),
        "users": _kv_colon(sections.get("USERS", [])),
        "groups": _kv_colon(sections.get("GROUPS", [])),
    }


def snapshot_from_result(res):
    facts = _kv_equals_facts(split_sections(res.stdout).get("FACTS", []))
    snap = build_snapshot(split_sections(res.stdout))
    return facts, snap


def _kv_equals_facts(lines):
    d = {}
    for line in lines:
        if "=" in line:
            k, v = line.split("=", 1)
            d[k.strip()] = v.strip()
    return d


# ---------------------------------------------------------------------------
# Diff (pure)
# ---------------------------------------------------------------------------

def diff_snapshots(base, cur, watch):
    """Return (items, package_changes, port_changes).

    items: list of {category, item, change, was, now} for dict categories.
    package_changes / port_changes: list of {change, name}.
    """
    items, pkgs, ports = [], [], []
    for cat in watch:
        b = base.get(cat)
        c = cur.get(cat)
        if b is None or c is None:
            continue
        if cat == "packages":
            bs, cs = set(b), set(c)
            pkgs += [{"change": "added", "name": p} for p in sorted(cs - bs)]
            pkgs += [{"change": "removed", "name": p} for p in sorted(bs - cs)]
        elif cat == "ports":
            bs, cs = set(b), set(c)
            ports += [{"change": "opened", "name": p} for p in sorted(cs - bs)]
            ports += [{"change": "closed", "name": p} for p in sorted(bs - cs)]
        else:
            for k in sorted(set(b) | set(c)):
                if k not in c:
                    items.append({"category": cat, "item": k,
                                  "change": "removed", "was": b[k], "now": None})
                elif k not in b:
                    items.append({"category": cat, "item": k,
                                  "change": "added", "was": None, "now": c[k]})
                elif b[k] != c[k]:
                    items.append({"category": cat, "item": k,
                                  "change": "changed", "was": b[k], "now": c[k]})
    return items, pkgs, ports


# ---------------------------------------------------------------------------
# Baseline / report IO
# ---------------------------------------------------------------------------

def _now():
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat()


def _generator():
    return {"tool": "linux-drift", "version": __version__, "build": BUILD}


def build_baseline(host_snaps, watch):
    return {
        "schema": BASELINE_SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "generated": _now(),
        "generator": _generator(),
        "watch": watch,
        "hosts": host_snaps,        # {host_label: {"hostname":..., "snapshot":...}}
    }


def write_json(path, doc):
    with open(path, "w") as fh:
        json.dump(doc, fh, indent=2)
        fh.write("\n")


def load_baseline(path):
    try:
        with open(path) as fh:
            doc = json.load(fh)
    except json.JSONDecodeError as e:
        raise ValueError("%s is not valid JSON: %s" % (path, e))
    if not isinstance(doc, dict) or doc.get("schema") != BASELINE_SCHEMA:
        raise ValueError("not a %s file: %s" % (BASELINE_SCHEMA, path))
    return doc


def load_report(path):
    try:
        with open(path) as fh:
            doc = json.load(fh)
    except json.JSONDecodeError as e:
        raise ValueError("%s is not valid JSON: %s" % (path, e))
    if not isinstance(doc, dict) or doc.get("schema") != REPORT_SCHEMA:
        raise ValueError("not a %s file: %s" % (REPORT_SCHEMA, path))
    return doc


def build_report(host_reports, watch, mode):
    ok = [h for h in host_reports if h["reachable"]]
    return {
        "schema": REPORT_SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "generated": _now(),
        "generator": _generator(),
        "watch": watch,
        "baseline_mode": mode,
        "summary": {
            "hosts_total": len(host_reports),
            "hosts_reachable": len(ok),
            "hosts_failed": len(host_reports) - len(ok),
            "hosts_missing_baseline": sum(1 for h in ok if h.get("missing_baseline")),
            "hosts_with_drift": sum(1 for h in ok if h["counts"]["total"] > 0),
            "drift_items": sum(h["counts"]["items"] for h in ok),
            "package_changes": sum(h["counts"]["packages"] for h in ok),
            "port_changes": sum(h["counts"]["ports"] for h in ok),
        },
        "hosts": host_reports,
    }


# ---------------------------------------------------------------------------
# Excel report
# ---------------------------------------------------------------------------

NAVY = "1F3864"
HIGH = "C00000"
MED = "ED7D31"
LOW = "FFC000"
GOOD = "70AD47"

CHANGE_FILL = {
    "changed": (LOW, "000000"),
    "removed": (HIGH, "FFFFFF"),
    "closed": (HIGH, "FFFFFF"),
    "added": (MED, "FFFFFF"),
    "opened": (MED, "FFFFFF"),
}


def write_report_xlsx(path, report):
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from xlsx_safe import guard, safe_sheet_name, sweep, verify

    wb = Workbook()
    used = set()

    def sheet(title):
        return wb.create_sheet(safe_sheet_name(title, used))

    def header(ws, cols):
        ws.append(cols)
        for c in ws[1]:
            c.font = Font(bold=True, color="FFFFFF")
            c.fill = PatternFill("solid", fgColor=NAVY)
            c.alignment = Alignment(vertical="top", wrap_text=True)
        ws.freeze_panes = "A2"

    def paint(ws, col, change):
        if change in CHANGE_FILL:
            fill, font = CHANGE_FILL[change]
            cell = ws.cell(ws.max_row, col)
            cell.fill = PatternFill("solid", fgColor=fill)
            cell.font = Font(color=font)

    hosts = report["hosts"]
    ok = [h for h in hosts if h["reachable"]]

    ws = wb.active
    ws.title = safe_sheet_name("Summary", used)
    header(ws, ["Host", "Distro", "Drift items", "Pkg changes", "Port changes",
                "Baseline"])
    for h in sorted(ok, key=lambda x: -x["counts"]["total"]):
        base = "missing" if h.get("missing_baseline") else "ok"
        ws.append([h["hostname"], h.get("distro", ""), h["counts"]["items"],
                   h["counts"]["packages"], h["counts"]["ports"], base])
        for c in ws[ws.max_row]:
            guard(c)
        if h["counts"]["total"]:
            ws.cell(ws.max_row, 3).fill = PatternFill("solid", fgColor=LOW)
        if h.get("missing_baseline"):
            cell = ws.cell(ws.max_row, 6)
            cell.fill = PatternFill("solid", fgColor=MED)
            cell.font = Font(color="FFFFFF")

    ws = sheet("Drifted Items")
    header(ws, ["Host", "Category", "Item", "Change", "Was", "Now"])
    for h in ok:
        for it in h.get("items", []):
            ws.append([h["hostname"], it["category"], it["item"], it["change"],
                       _clip(it["was"]), _clip(it["now"])])
            for c in ws[ws.max_row]:
                guard(c)
            paint(ws, 4, it["change"])

    ws = sheet("Package Changes")
    header(ws, ["Host", "Change", "Package"])
    for h in ok:
        for p in h.get("package_changes", []):
            ws.append([h["hostname"], p["change"], p["name"]])
            for c in ws[ws.max_row]:
                guard(c)
            paint(ws, 2, p["change"])

    ws = sheet("Port Changes")
    header(ws, ["Host", "Change", "Port"])
    for h in ok:
        for p in h.get("port_changes", []):
            ws.append([h["hostname"], p["change"], p["name"]])
            for c in ws[ws.max_row]:
                guard(c)
            paint(ws, 2, p["change"])

    ws = sheet("Errors")
    header(ws, ["Host", "Error"])
    for h in hosts:
        if not h["reachable"]:
            ws.append([h["host"], h.get("error") or "unreachable"])
            for c in ws[ws.max_row]:
                guard(c)
                c.fill = PatternFill("solid", fgColor=HIGH)
                c.font = Font(color="FFFFFF")
        elif h.get("missing_baseline"):
            ws.append([h["host"], "no baseline for this host"])
            for c in ws[ws.max_row]:
                guard(c)

    ws = sheet("About")
    s = report["summary"]
    about = [
        ("Tool", "linux-drift %s" % __version__),
        ("Build", report["generator"].get("build", BUILD)),
        ("Generated", report["generated"]),
        ("Baseline mode", report.get("baseline_mode", "self")),
        ("Watched", ", ".join(report.get("watch", []))),
        ("Hosts total", s["hosts_total"]),
        ("Hosts reachable", s["hosts_reachable"]),
        ("Hosts missing baseline", s["hosts_missing_baseline"]),
        ("Hosts with drift", s["hosts_with_drift"]),
        ("Drift items", s["drift_items"]),
        ("Package changes", s["package_changes"]),
        ("Port changes", s["port_changes"]),
        ("Note", "Report-only. sshd state is the effective config (sshd -T), so "
                 "drop-in precedence is reflected."),
    ]
    for k, v in about:
        ws.append([k, v])
        guard(ws.cell(ws.max_row, 2))
    ws.column_dimensions["A"].width = 24
    ws.column_dimensions["B"].width = 74

    for w in wb.worksheets:
        for col in "ABCDEF":
            if w[col + "1"].value:
                w.column_dimensions[col].width = max(
                    w.column_dimensions[col].width or 0, 16)

    swept = sweep(wb)
    wb.save(path)
    bad = verify(path)
    if bad:
        raise RuntimeError("report has formula cells after sweep: %s" % bad)
    return swept


def _clip(v, n=200):
    if v is None:
        return ""
    v = str(v)
    return v if len(v) <= n else v[:n] + "..."


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def say(msg):
    print(msg, file=sys.stderr, flush=True)


def _collect(hosts, cfg, workers):
    script = build_collect_script()
    out = {}
    order = []
    for res in run_fleet(hosts, script, cfg, workers=workers):
        order.append(res.host)
        if res.ok:
            facts, snap = snapshot_from_result(res)
            out[res.host] = {"ok": True, "hostname": facts.get("hostname", res.host),
                             "distro": facts.get("distro", ""), "snapshot": snap}
        else:
            out[res.host] = {"ok": False, "error": res.error}
    return out, order


def do_capture(hosts, cfg, args):
    watch = args.watch
    say("linux-drift %s [build %s] — capture, %d host(s)"
        % (__version__, BUILD, len(hosts)))
    collected, order = _collect(hosts, cfg, args.workers)
    host_snaps = {}
    for host in order:
        c = collected[host]
        if c["ok"]:
            host_snaps[host] = {"hostname": c["hostname"], "distro": c["distro"],
                                "snapshot": c["snapshot"]}
            say("  %-40s captured" % c["hostname"])
        else:
            say("  %-40s FAILED: %s" % (host, c["error"]))
    baseline = build_baseline(host_snaps, watch)
    write_json(args.baseline, baseline)
    say("\nBaseline: %s  (%d host(s))" % (args.baseline, len(host_snaps)))
    return baseline


def do_check(hosts, cfg, args):
    watch = args.watch
    baseline = load_baseline(args.baseline)
    golden_snap = None
    if args.golden:
        golden_snap = _pick_golden(baseline, args.golden_host)
    say("linux-drift %s [build %s] — check, %d host(s)%s"
        % (__version__, BUILD, len(hosts), ", golden" if args.golden else ""))
    collected, order = _collect(hosts, cfg, args.workers)
    reports = []
    for host in order:
        c = collected[host]
        if not c["ok"]:
            reports.append({"host": host, "reachable": False, "error": c["error"],
                            "counts": {"items": 0, "packages": 0, "ports": 0,
                                       "total": 0}})
            say("  %-40s FAILED: %s" % (host, c["error"]))
            continue
        if golden_snap is not None:
            base_snap = golden_snap
            missing = False
        else:
            entry = baseline["hosts"].get(host)
            base_snap = entry["snapshot"] if entry else None
            missing = entry is None
        if base_snap is None:
            reports.append({"host": host, "hostname": c["hostname"],
                            "distro": c["distro"], "reachable": True,
                            "missing_baseline": True, "items": [],
                            "package_changes": [], "port_changes": [],
                            "counts": {"items": 0, "packages": 0, "ports": 0,
                                       "total": 0}})
            say("  %-40s no baseline" % c["hostname"])
            continue
        items, pkgs, ports = diff_snapshots(base_snap, c["snapshot"], watch)
        total = len(items) + len(pkgs) + len(ports)
        reports.append({"host": host, "hostname": c["hostname"],
                        "distro": c["distro"], "reachable": True,
                        "missing_baseline": missing, "items": items,
                        "package_changes": pkgs, "port_changes": ports,
                        "counts": {"items": len(items), "packages": len(pkgs),
                                   "ports": len(ports), "total": total}})
        say("  %-40s %d drift item(s)  %d pkg  %d port"
            % (c["hostname"], len(items), len(pkgs), len(ports)))
    reports.sort(key=lambda r: (not r["reachable"], -r["counts"]["total"]))
    mode = "golden" if args.golden else "self"
    report = build_report(reports, watch, mode)
    write_json(args.report, report)
    write_report_xlsx(args.output, report)
    s = report["summary"]
    say("\nReport: %s\nExcel:  %s" % (args.report, args.output))
    say("Totals: %d host(s) with drift, %d items, %d pkg changes, %d port changes"
        % (s["hosts_with_drift"], s["drift_items"], s["package_changes"],
           s["port_changes"]))
    return report


def _pick_golden(baseline, golden_host):
    hosts = baseline["hosts"]
    if golden_host:
        if golden_host not in hosts:
            raise ValueError("golden host %r not in baseline" % golden_host)
        return hosts[golden_host]["snapshot"]
    if len(hosts) == 1:
        return next(iter(hosts.values()))["snapshot"]
    raise ValueError("baseline has %d hosts; pass --golden-host NAME to pick one"
                     % len(hosts))


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_cfg(args):
    cfg = SSHConfig(
        user=args.user, port=args.port, identity=args.identity,
        escalate=args.escalate, ask_ssh_pass=args.ask_ssh_pass,
        ssh_pass_env=args.ssh_pass_env, ask_sudo_pass=args.ask_sudo_pass,
        sudo_pass_same_as_ssh=args.sudo_pass_same_as_ssh,
        host_key_checking=args.host_key_checking, ssh_opts=args.ssh_opt,
        connect_timeout=args.connect_timeout, cmd_timeout=args.cmd_timeout)
    cfg.resolve_passwords()
    return cfg


def _add_conn_args(ap):
    ap.add_argument("-H", "--hosts", metavar="FILE", help="host list file")
    ap.add_argument("-u", "--user", help="default SSH user")
    ap.add_argument("-p", "--port", help="default SSH port")
    ap.add_argument("-i", "--identity", help="SSH private key")
    ap.add_argument("--escalate", choices=("none", "sudo"), default="sudo",
                    help="sudo lets the scan read sshd -T, shadow, etc.")
    ap.add_argument("--ask-ssh-pass", action="store_true")
    ap.add_argument("--ssh-pass-env", metavar="VAR")
    ap.add_argument("--ask-sudo-pass", action="store_true")
    ap.add_argument("--sudo-pass-same-as-ssh", action="store_true")
    ap.add_argument("--ssh-opt", action="append", default=[], metavar="OPT")
    ap.add_argument("--host-key-checking", default="accept-new")
    ap.add_argument("--connect-timeout", type=int, default=10)
    ap.add_argument("--cmd-timeout", type=int, default=120)
    ap.add_argument("--workers", type=int, default=8)


def _watch_arg(value):
    cats = [c.strip() for c in value.split(",") if c.strip()]
    bad = [c for c in cats if c not in CATEGORIES]
    if bad:
        raise argparse.ArgumentTypeError(
            "unknown watch categories: %s (choose from %s)"
            % (", ".join(bad), ", ".join(CATEGORIES)))
    return cats


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="linux-drift",
        description="Configuration drift detection for a RHEL 9 fleet (report-only).")
    ap.add_argument("--version", action="version",
                    version="linux-drift %s (build %s)" % (__version__, BUILD))
    sub = ap.add_subparsers(dest="cmd", required=True)

    cap = sub.add_parser("capture", help="snapshot the fleet into a baseline")
    _add_conn_args(cap)
    cap.add_argument("--watch", type=_watch_arg, default=CATEGORIES,
                     help="categories to watch (default: all)")
    cap.add_argument("-o", "--baseline", default="drift_baseline.json")

    chk = sub.add_parser("check", help="diff the fleet against a baseline")
    _add_conn_args(chk)
    chk.add_argument("--baseline", required=True)
    chk.add_argument("--watch", type=_watch_arg, default=CATEGORIES,
                     help="categories to diff (default: all)")
    chk.add_argument("--golden", action="store_true",
                     help="compare every host against one reference snapshot")
    chk.add_argument("--golden-host", metavar="NAME",
                     help="which baseline host is the golden reference")
    chk.add_argument("--report", default="drift_report.json")
    chk.add_argument("-o", "--output", default="drift_report.xlsx")

    rp = sub.add_parser("report", help="re-render a drift report to xlsx (no SSH)")
    rp.add_argument("--report", required=True)
    rp.add_argument("-o", "--output", default="drift_report.xlsx")

    args = ap.parse_args(argv)

    if args.cmd == "report":
        try:
            rep = load_report(args.report)
        except ValueError as e:
            say("error: %s" % e)
            return 2
        write_report_xlsx(args.output, rep)
        say("Report: %s" % args.output)
        return 0

    hosts = parse_hosts(args.hosts) if getattr(args, "hosts", None) else []
    if not hosts:
        ap.error("no hosts: pass -H/--hosts FILE")
    cfg = build_cfg(args)

    if args.cmd == "capture":
        do_capture(hosts, cfg, args)
    elif args.cmd == "check":
        try:
            do_check(hosts, cfg, args)
        except ValueError as e:
            say("error: %s" % e)
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

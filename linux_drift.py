#!/usr/bin/env python3
"""
linux_drift.py: configuration drift detection for a RHEL 9 fleet.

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
  files     mode/owner/group/sha256 of security-relevant /etc files,
            including sshd_config.d and sudoers.d
  packages  installed package names (add/remove; version drift is linux-patch)
  ports     listening TCP/UDP ports, with the address they listen on
  users     account name -> uid
  groups    group name -> gid
"""

import argparse
import datetime as _dt
import json
import os
import re
import stat
import sys
import tempfile

from ssh_exec import SSHConfig, host_label, parse_hosts, run_fleet

__version__ = "1.1.0"
BUILD = "2026-12-30.not-checked"

BASELINE_SCHEMA = "linux-drift.baseline"
REPORT_SCHEMA = "linux-drift.report"
SCHEMA_VERSION = "1.1"

EXIT_OK, EXIT_DRIFT, EXIT_USAGE, EXIT_INCOMPLETE = 0, 1, 2, 3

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
# Drop-in directories: every file that the glob matches is watched.
WATCH_GLOBS = [("/etc/ssh/sshd_config.d", "*.conf"), ("/etc/sudoers.d", "*")]

# Password hashes carry a random salt, so their content differs between two
# hosts that are configured the same. --golden compares only their rights.
PER_HOST_CONTENT = {"/etc/shadow", "/etc/gshadow"}

UNREADABLE = "UNREADABLE"


# ---------------------------------------------------------------------------
# Remote collector
# ---------------------------------------------------------------------------

def build_collect_script(files=None, globs=None):
    sysctl = " ".join(SYSCTL_KEYS)
    files = " ".join(WATCH_FILES if files is None else files)
    globs = WATCH_GLOBS if globs is None else globs
    tmpl = r"""
set -u
export LC_ALL=C
PATH="$PATH:/usr/sbin:/sbin"
STATUS=""
status() { STATUS="$STATUS$1=$2
"; }

echo "===FACTS==="
echo "hostname=$(hostname -f 2>/dev/null || hostname 2>/dev/null)"
echo "distro=$( (. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME") || echo unknown)"

# run SECTION TOOL COMMAND...: print the output, remember whether it worked.
# An empty answer is a failure too: none of these lists is empty on a live host.
run() {
  sec="$1"; tool="$2"; shift 2
  echo "===$sec==="
  if ! command -v "$tool" >/dev/null 2>&1; then
    status "$sec" "$tool is not installed"; return 0
  fi
  if out="$("$@" 2>/dev/null)" && [ -n "$out" ]; then
    printf '%s\n' "$out" | sort -u
    status "$sec" ok
  else
    status "$sec" "$tool failed or gave no output"
  fi
}

ports() { ss -H -lntu | awk '{print $1 "/" $5}'; }
ids() { getent "$1" | awk -F: '{print $1 ":" $3}'; }
set -o pipefail

run SSHD sshd sshd -T

echo "===SYSCTL==="
if command -v sysctl >/dev/null 2>&1; then
  n=0
  for k in __SYSCTL__; do
    v="$(sysctl -n "$k" 2>/dev/null)" || continue
    printf '%s = %s\n' "$k" "$v"; n=$((n + 1))
  done
  if [ "$n" -gt 0 ]; then status SYSCTL ok; else status SYSCTL "sysctl failed"; fi
else
  status SYSCTL "sysctl is not installed"
fi

echo "===FILES==="
one_file() {  # $1=path  $2=hash, or empty to compute it
  meta="$(stat -L -c '%a|%U|%G' "$1" 2>/dev/null)" || meta="?|?|?"
  h="$2"
  if [ -z "$h" ]; then
    h="$(sha256sum < "$1" 2>/dev/null | awk '{print $1}')" || h=""
  fi
  printf '%s|%s|%s\n' "$(printf '%s' "$1" | tr '\n\r' '??')" "$meta" "${h:-__UNREADABLE__}"
}
for f in __FILES__; do
  [ -f "$f" ] && one_file "$f" ""
done
drop_ins() {  # $1=directory  $2=pattern
  [ -d "$1" ] || return 0
  if [ ! -r "$1" ] || [ ! -x "$1" ]; then one_file "$1" __UNREADABLE__; return 0; fi
  for f in "$1"/$2; do
    [ -f "$f" ] && one_file "$f" ""
  done
  return 0
}
__GLOBS__
status FILES ok

if command -v rpm >/dev/null 2>&1; then run PACKAGES rpm rpm -qa --qf '%{NAME}\n'
else run PACKAGES dpkg-query dpkg-query -W -f '${Package}\n'
fi
run PORTS ss ports
run USERS getent ids passwd
run GROUPS getent ids group

echo "===STATUS==="
printf '%s' "$STATUS"
echo "===END==="
"""
    return (tmpl.replace("__SYSCTL__", sysctl).replace("__FILES__", files)
            .replace("__GLOBS__", "\n".join("drop_ins %s '%s'" % g for g in globs))
            .replace("__UNREADABLE__", UNREADABLE))


# ---------------------------------------------------------------------------
# Parsing / snapshot (pure)
# ---------------------------------------------------------------------------

def split_sections(stdout):
    out, cur = {}, None
    for line in stdout.split("\n"):
        s = line.strip()
        m = re.match(r"^===([A-Z]+)===$", s)
        if m:
            cur = m.group(1)
            out.setdefault(cur, [])
            continue
        if cur is not None:
            out[cur].append(line)
    return out


MULTI = " | "


def _kv_space(lines):
    """'key value...' -> {key: value}. First token is the key.

    sshd -T prints port, listenaddress, allowusers and others once per value:
    all of them are kept, sorted and joined.
    """
    d = {}
    for line in lines:
        line = line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        d.setdefault(parts[0], set()).add(parts[1] if len(parts) > 1 else "")
    return {k: MULTI.join(sorted(v)) for k, v in d.items()}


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
        parts = line.rsplit("|", 4)         # a file name may hold a "|"
        if len(parts) == 5:
            path, mode, owner, group, sha = parts
            d[path] = "%s|%s|%s|%s" % (mode, owner, group, sha)
    return d


def build_snapshot(sections):
    """{category: state}. A category that could not be collected is None, which
    is not the same as empty."""
    snap = {
        "sshd": _kv_space(sections.get("SSHD", [])),
        "sysctl": _kv_equals(sections.get("SYSCTL", [])),
        "files": _files(sections.get("FILES", [])),
        "packages": sorted(set(s.strip() for s in sections.get("PACKAGES", []) if s.strip())),
        "ports": sorted(set(s.strip() for s in sections.get("PORTS", []) if s.strip())),
        "users": _kv_colon(sections.get("USERS", [])),
        "groups": _kv_colon(sections.get("GROUPS", [])),
    }
    status = collect_status(sections)
    return {c: None if c in status else v for c, v in snap.items()}


def collect_status(sections):
    """{category: reason} for every category that was not collected."""
    said = _kv_equals_facts(sections.get("STATUS", []))
    return {c: said.get(c.upper(), "no answer") for c in CATEGORIES
            if said.get(c.upper()) != "ok"}


def snapshot_from_result(res):
    sections = split_sections(res.stdout)
    return _kv_equals_facts(sections.get("FACTS", [])), build_snapshot(sections)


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

def _port_parts(p):
    """'tcp/127.0.0.1:22' -> ('tcp', '127.0.0.1', '22')."""
    proto, _, rest = p.partition("/")
    addr, _, port = rest.rpartition(":")
    return proto, addr, port


def as_v1_0(snap):
    """`snap` in the terms of a 1.0 baseline, so that an old baseline does not
    report the new detail as drift."""
    out = dict(snap)
    if out.get("ports") is not None:
        out["ports"] = sorted({"%s/%s" % (p[0], p[2])
                               for p in map(_port_parts, out["ports"])})
    if out.get("sshd") is not None:
        out["sshd"] = {k: v.rsplit(MULTI, 1)[-1] for k, v in out["sshd"].items()}
    if out.get("files") is not None:
        out["files"] = {k: v for k, v in out["files"].items()
                        if not k.startswith("/etc/sudoers.d")}
    return out


def base_v1_0(snap):
    """A 1.0 baseline stored a category or a hash that it could not read as
    empty. Say so instead of comparing it."""
    out = {k: v or None for k, v in snap.items()}
    if out.get("files"):
        out["files"] = {k: v + UNREADABLE if v.endswith("|") else v
                        for k, v in out["files"].items()}
    return out


def for_golden(snap):
    """`snap` without what differs between two equal hosts: the content of the
    password files, and the host's own IP addresses."""
    out = dict(snap)
    if out.get("files") is not None:
        out["files"] = {k: v.rsplit("|", 1)[0] + "|" if k in PER_HOST_CONTENT else v
                        for k, v in out["files"].items()}
    if out.get("ports") is not None:
        def scope(p):
            proto, addr, port = _port_parts(p)
            bare = addr.strip("[]")
            if not addr or bare in ("*", "0.0.0.0", "::", "::1") or bare.startswith("127."):
                return p
            return "%s/<host address>:%s" % (proto, port)
        out["ports"] = sorted({scope(p) for p in out["ports"]})
    return out


def not_checked(base, cur, watch, reasons=None):
    """[{category, item, reason}] for everything `watch` asks for that could not
    be compared."""
    out = []
    for cat in watch:
        b, c = base.get(cat), cur.get(cat)
        if c is None:
            why = (reasons or {}).get(cat, "not collected")
            out.append({"category": cat, "item": "(all)", "reason": why})
        elif b is None:
            out.append({"category": cat, "item": "(all)",
                        "reason": "not in the baseline"})
        elif cat == "files":
            for k in sorted(set(b) | set(c)):
                where = [n for n, s in (("in the baseline", b), ("now", c))
                         if s.get(k, "").endswith("|" + UNREADABLE)]
                if where:
                    out.append({"category": cat, "item": k,
                                "reason": "content could not be read " +
                                          " and ".join(where)})
    return out


def diff_snapshots(base, cur, watch):
    """Return (items, package_changes, port_changes).

    items: list of {category, item, change, was, now} for dict categories.
    package_changes / port_changes: list of {change, name}.
    What could not be compared is left out here and listed by not_checked().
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
                was, now = b.get(k), c.get(k)
                if was == now:
                    continue
                if (cat == "files" and was and now and
                        UNREADABLE in (was.rsplit("|", 1)[1], now.rsplit("|", 1)[1])
                        and was.rsplit("|", 1)[0] == now.rsplit("|", 1)[0]):
                    continue        # same rights, content unknown
                change = ("removed" if k not in c else
                          "added" if k not in b else "changed")
                items.append({"category": cat, "item": k, "change": change,
                              "was": was, "now": now})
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


def _write_private(path, save):
    """Let save(temporary path) write the file, readable by the owner only, then
    put it in place in one step. A crash leaves the old file as it was."""
    path = os.path.realpath(path)
    if os.path.exists(path) and not stat.S_ISREG(os.stat(path).st_mode):
        save(path)                  # /dev/stdout and the like
        return
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".drift-")
    os.close(fd)
    try:
        save(tmp)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def write_json(path, doc):
    def save(p):
        with open(p, "w") as fh:
            json.dump(doc, fh, indent=2)
            fh.write("\n")
    _write_private(path, save)


def load_baseline(path):
    try:
        with open(path) as fh:
            doc = json.load(fh)
    except ValueError as e:         # broken JSON or broken UTF-8
        raise ValueError("%s is not valid JSON: %s" % (path, e))
    if not isinstance(doc, dict) or doc.get("schema") != BASELINE_SCHEMA:
        raise ValueError("not a %s file: %s" % (BASELINE_SCHEMA, path))
    hosts = doc.get("hosts")
    if not isinstance(hosts, dict) or not all(
            isinstance(h, dict) and isinstance(h.get("snapshot"), dict)
            for h in hosts.values()):
        raise ValueError("not a complete baseline: %s" % path)
    return doc


def load_report(path):
    try:
        with open(path) as fh:
            doc = json.load(fh)
    except ValueError as e:         # broken JSON or broken UTF-8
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
            "hosts_not_fully_checked": sum(1 for h in ok if h.get("not_checked")),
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
    from xlsx_safe import clean, guard, safe_sheet_name, sweep, verify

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

    def add(ws, row):
        ws.append([clean(v) for v in row])
        for c in ws[ws.max_row]:
            guard(c)

    def alarm(ws):
        for c in ws[ws.max_row]:
            c.fill = PatternFill("solid", fgColor=HIGH)
            c.font = Font(color="FFFFFF")

    # Hosts are named as in the host list: what a machine calls itself may be
    # empty, wrong, or the same on two machines.
    hosts = report["hosts"]
    ok = [h for h in hosts if h["reachable"]]

    ws = wb.active
    ws.title = safe_sheet_name("Summary", used)
    header(ws, ["Host", "Reports as", "Distro", "Drift items", "Pkg changes",
                "Port changes", "Not checked", "Baseline"])
    for h in sorted(hosts, key=lambda x: (x["reachable"], -x["counts"]["total"])):
        if not h["reachable"]:
            add(ws, [h["host"], "", "", "", "", "", "everything",
                     "FAILED: %s" % (h.get("error") or "unreachable")])
            alarm(ws)
            continue
        base = "missing" if h.get("missing_baseline") else "ok"
        gaps = len(h.get("not_checked") or [])
        add(ws, [h["host"], h.get("hostname") or "", h.get("distro", ""),
                 h["counts"]["items"], h["counts"]["packages"],
                 h["counts"]["ports"], gaps, base])
        if h["counts"]["total"]:
            ws.cell(ws.max_row, 4).fill = PatternFill("solid", fgColor=LOW)
        for col, bad in ((7, gaps), (8, h.get("missing_baseline"))):
            if bad:
                cell = ws.cell(ws.max_row, col)
                cell.fill = PatternFill("solid", fgColor=MED)
                cell.font = Font(color="FFFFFF")

    ws = sheet("Drifted Items")
    header(ws, ["Host", "Category", "Item", "Change", "Was", "Now"])
    for h in ok:
        for it in h.get("items", []):
            add(ws, [h["host"], it["category"], it["item"], it["change"],
                     it["was"] or "", it["now"] or ""])
            paint(ws, 4, it["change"])

    for title, key, what in (("Package Changes", "package_changes", "Package"),
                             ("Port Changes", "port_changes", "Port")):
        ws = sheet(title)
        header(ws, ["Host", "Change", what])
        for h in ok:
            for p in h.get(key, []):
                add(ws, [h["host"], p["change"], p["name"]])
                paint(ws, 2, p["change"])

    ws = sheet("Not Checked")
    header(ws, ["Host", "Category", "Item", "Reason"])
    for h in ok:
        for n in h.get("not_checked") or []:
            add(ws, [h["host"], n["category"], n["item"], n["reason"]])

    ws = sheet("Errors")
    header(ws, ["Host", "Error"])
    for h in hosts:
        if not h["reachable"]:
            add(ws, [h["host"], h.get("error") or "unreachable"])
            alarm(ws)
        elif h.get("missing_baseline"):
            add(ws, [h["host"], "no baseline for this host"])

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
        ("Hosts not fully checked", s.get("hosts_not_fully_checked", 0)),
        ("Hosts missing baseline", s["hosts_missing_baseline"]),
        ("Hosts with drift", s["hosts_with_drift"]),
        ("Drift items", s["drift_items"]),
        ("Package changes", s["package_changes"]),
        ("Port changes", s["port_changes"]),
        ("Note", "Report-only. sshd state is the effective config (sshd -T), so "
                 "drop-in precedence is reflected."),
    ]
    for k, v in about:
        add(ws, [k, v])
    ws.column_dimensions["A"].width = 24
    ws.column_dimensions["B"].width = 74

    for w in wb.worksheets:
        for col in "ABCDEFGH":
            if w[col + "1"].value:
                w.column_dimensions[col].width = max(
                    w.column_dimensions[col].width or 0, 16)

    swept = sweep(wb)

    def save(p):
        wb.save(p)
        bad = verify(p)
        if bad:
            raise RuntimeError("report has formula cells after sweep: %s" % bad)
    _write_private(path, save)
    return swept


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def say(msg):
    """Print to stderr. Host names and errors come from remote machines, so
    anything that could drive the terminal is shown as an escape instead."""
    msg = "".join(c if c.isprintable() or c == "\n"
                  else c.encode("unicode_escape").decode() for c in str(msg))
    print(msg.encode("utf-8", "backslashreplace").decode(),
          file=sys.stderr, flush=True)


def unique_hosts(hosts):
    seen, out = set(), []
    for h in hosts:
        label = host_label(h)
        if label in seen:
            say("note: %s is in the host list twice, used once" % label)
            continue
        seen.add(label)
        out.append(h)
    return out


def _target(label):
    """'admin@web01:2222' -> 'web01'."""
    t = label.rsplit("@", 1)[-1]
    m = re.match(r"^\[(.+)\]:\d+$", t) or re.match(r"^([^:]+):\d+$", t)
    return m.group(1) if m else t


def find_host(hosts, label):
    """The key of `label` in a baseline. The same machine may be written with
    another user or port in the host list, so its name alone will do when it is
    not ambiguous."""
    if label in hosts:
        return label
    same = [k for k in hosts if _target(k) == _target(label)]
    return same[0] if len(same) == 1 else None


def _collect(hosts, cfg, workers):
    out = {}
    for res in run_fleet(hosts, build_collect_script(), cfg, workers=workers):
        sections = split_sections(res.stdout or "")
        if res.ok and "END" in sections:
            facts, snap = snapshot_from_result(res)
            out[res.host] = {"ok": True, "hostname": facts.get("hostname") or "",
                             "distro": facts.get("distro", ""), "snapshot": snap,
                             "reasons": collect_status(sections)}
        else:
            out[res.host] = {"ok": False, "error": res.error or
                             "the collector was interrupted"}
    return out


def do_capture(hosts, cfg, args):
    """Write the baseline. Returns the exit code."""
    watch = args.watch or CATEGORIES
    old = load_baseline(args.baseline) if os.path.exists(args.baseline) else None
    say("linux-drift %s [build %s]: capture, %d host(s)"
        % (__version__, BUILD, len(hosts)))
    collected = _collect(hosts, cfg, args.workers)
    host_snaps, kept, failed, gaps = {}, 0, 0, 0
    for host, c in collected.items():
        if c["ok"]:
            snap = {k: v for k, v in c["snapshot"].items() if k in watch}
            host_snaps[host] = {"hostname": c["hostname"], "distro": c["distro"],
                                "captured": _now(), "format": SCHEMA_VERSION,
                                "snapshot": snap}
            say("  %-40s captured" % host)
            for n in not_checked(snap, snap, watch, c["reasons"]):
                gaps += 1
                say("  %-40s NOT CAPTURED: %s %s: %s"
                    % ("", n["category"], n["item"], n["reason"]))
            continue
        failed += 1
        say("  %-40s FAILED: %s" % (host, c["error"]))
        key = find_host(old["hosts"], host) if old else None
        if key and key not in collected or key == host:
            host_snaps[key] = old["hosts"][key]
            kept += 1
            say("  %-40s its previous baseline is kept" % "")
    if failed == len(collected):
        say("\nNo host answered. %s was not written." % args.baseline)
        return EXIT_INCOMPLETE
    if old:
        write_json(args.baseline + ".previous", old)
    write_json(args.baseline, build_baseline(host_snaps, watch))
    say("\nBaseline: %s  (%d host(s)%s)" % (
        args.baseline, len(host_snaps),
        ", %d kept from the previous one" % kept if kept else ""))
    if old:
        say("Previous: %s.previous" % args.baseline)
    return EXIT_INCOMPLETE if failed or gaps else EXIT_OK


def do_check(hosts, cfg, args):
    """Diff the fleet and write the reports. Returns the exit code."""
    baseline = load_baseline(args.baseline)
    watch = args.watch or [c for c in baseline.get("watch") or CATEGORIES
                           if c in CATEGORIES]
    golden = args.golden or bool(args.golden_host)
    golden_key = _golden_key(baseline, args.golden_host) if golden else None
    say("linux-drift %s [build %s]: check, %d host(s)%s"
        % (__version__, BUILD, len(hosts), ", golden" if golden else ""))
    zero = {"items": 0, "packages": 0, "ports": 0, "total": 0}
    reports, old_format = [], False
    for host, c in _collect(hosts, cfg, args.workers).items():
        if not c["ok"]:
            reports.append({"host": host, "reachable": False, "error": c["error"],
                            "counts": dict(zero)})
            say("  %-40s FAILED: %s" % (host, c["error"]))
            continue
        rec = {"host": host, "hostname": c["hostname"], "distro": c["distro"],
               "reachable": True, "missing_baseline": False, "items": [],
               "package_changes": [], "port_changes": [], "not_checked": [],
               "counts": dict(zero)}
        reports.append(rec)
        key = golden_key if golden else find_host(baseline["hosts"], host)
        if key is None:
            rec["missing_baseline"] = True
            say("  %-40s NO BASELINE" % host)
            continue
        entry = baseline["hosts"][key]
        base, cur = entry["snapshot"], c["snapshot"]
        if entry.get("format") is None:
            old_format = True
            base, cur = base_v1_0(base), as_v1_0(cur)
        if golden:
            base, cur = for_golden(base), for_golden(cur)
        items, pkgs, ports = diff_snapshots(base, cur, watch)
        rec.update(items=items, package_changes=pkgs, port_changes=ports,
                   not_checked=not_checked(base, cur, watch, c["reasons"]))
        rec["counts"] = {"items": len(items), "packages": len(pkgs),
                         "ports": len(ports),
                         "total": len(items) + len(pkgs) + len(ports)}
        say("  %-40s %d drift item(s)  %d pkg  %d port"
            % (host, len(items), len(pkgs), len(ports)))
        for n in rec["not_checked"]:
            say("  %-40s NOT CHECKED: %s %s: %s"
                % ("", n["category"], n["item"], n["reason"]))
    reports.sort(key=lambda r: (not r["reachable"], -r["counts"]["total"]))
    report = build_report(reports, watch, "golden" if golden else "self")
    write_json(args.report, report)
    write_report_xlsx(args.output, report)
    s = report["summary"]
    say("\nReport: %s\nExcel:  %s" % (args.report, args.output))
    say("Totals: %d host(s) with drift, %d items, %d pkg changes, %d port changes"
        % (s["hosts_with_drift"], s["drift_items"], s["package_changes"],
           s["port_changes"]))
    if old_format:
        say("note: the baseline was captured by linux-drift 1.0. It has no listen "
            "addresses,\n      no sudoers.d and one value per sshd option. "
            "Capture again to watch those.")
    if s["hosts_failed"] or s["hosts_missing_baseline"] or s["hosts_not_fully_checked"]:
        say("NOT COMPLETE: %d host(s) failed, %d without a baseline, "
            "%d not fully checked" % (s["hosts_failed"], s["hosts_missing_baseline"],
                                      s["hosts_not_fully_checked"]))
        return EXIT_INCOMPLETE
    return EXIT_DRIFT if s["hosts_with_drift"] else EXIT_OK


def _golden_key(baseline, golden_host):
    hosts = baseline["hosts"]
    if golden_host:
        key = find_host(hosts, golden_host)
        if key is None:
            raise ValueError("golden host %r not in baseline" % golden_host)
        return key
    if len(hosts) == 1:
        return next(iter(hosts))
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


def _positive(v):
    n = int(v)
    if n < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return n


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
    ap.add_argument("--connect-timeout", type=_positive, default=10)
    ap.add_argument("--cmd-timeout", type=_positive, default=120)
    ap.add_argument("--workers", type=_positive, default=8)


def _watch_arg(value):
    cats = [c.strip() for c in value.split(",") if c.strip()]
    bad = [c for c in cats if c not in CATEGORIES]
    if bad:
        raise argparse.ArgumentTypeError(
            "unknown watch categories: %s (choose from %s)"
            % (", ".join(bad), ", ".join(CATEGORIES)))
    if not cats:
        raise argparse.ArgumentTypeError("names no category")
    return list(dict.fromkeys(cats))


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="linux-drift",
        description="Configuration drift detection for a RHEL 9 fleet (report-only).")
    ap.add_argument("--version", action="version",
                    version="linux-drift %s (build %s)" % (__version__, BUILD))
    sub = ap.add_subparsers(dest="cmd", required=True)

    cap = sub.add_parser("capture", help="snapshot the fleet into a baseline")
    _add_conn_args(cap)
    cap.add_argument("--watch", type=_watch_arg, metavar="LIST",
                     help="categories to store, separated by commas: %s "
                          "(default: all)" % ", ".join(CATEGORIES))
    cap.add_argument("-o", "--baseline", default="drift_baseline.json")

    chk = sub.add_parser("check", help="diff the fleet against a baseline")
    _add_conn_args(chk)
    chk.add_argument("--baseline", required=True)
    chk.add_argument("--watch", type=_watch_arg, metavar="LIST",
                     help="categories to diff (default: those in the baseline)")
    chk.add_argument("--golden", action="store_true",
                     help="compare every host against one reference snapshot")
    chk.add_argument("--golden-host", metavar="NAME",
                     help="which baseline host is the golden reference "
                          "(turns --golden on)")
    chk.add_argument("--report", default="drift_report.json")
    chk.add_argument("-o", "--output", default="drift_report.xlsx")

    rp = sub.add_parser("report", help="re-render a drift report to xlsx (no SSH)")
    rp.add_argument("--report", required=True)
    rp.add_argument("-o", "--output", default="drift_report.xlsx")

    args = ap.parse_args(argv)

    try:
        if args.cmd == "report":
            rep = load_report(args.report)
            try:
                write_report_xlsx(args.output, rep)
            except (KeyError, TypeError, AttributeError) as e:
                raise ValueError("%s is not a complete report: %r" % (args.report, e))
            say("Report: %s" % args.output)
            return EXIT_OK

        hosts = unique_hosts(parse_hosts(args.hosts)) if args.hosts else []
        if not hosts:
            ap.error("no hosts: pass -H/--hosts FILE")
        cfg = build_cfg(args)
        return (do_capture if args.cmd == "capture" else do_check)(hosts, cfg, args)
    except (OSError, RuntimeError, ValueError) as e:
        say("error: %s" % e)
        return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())

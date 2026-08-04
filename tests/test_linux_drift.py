import json
import os

import pytest

import linux_drift as ld
from ssh_exec import Result

FIX = os.path.join(os.path.dirname(__file__), "fixtures")


def fixture(name):
    with open(os.path.join(FIX, name)) as fh:
        return fh.read()


def snap(name):
    _, s = ld.snapshot_from_result(Result("web01.hostname.loc", ok=True,
                                          stdout=fixture(name)))
    return s


# --- snapshot building ------------------------------------------------------

def test_build_snapshot_shapes():
    s = snap("baseline_host.txt")
    assert s["sshd"]["permitrootlogin"] == "no"
    assert s["sysctl"]["net.ipv4.ip_forward"] == "0"
    assert s["files"]["/etc/passwd"] == "0644|root|root|aaaa1111"
    assert "httpd" in s["packages"]
    assert "tcp/443" in s["ports"]
    assert s["users"]["alice"] == "1001"
    assert s["groups"]["wheel"] == "10"


def test_kv_space_first_token_is_key():
    d = ld._kv_space(["permitrootlogin no", "ciphers a,b,c", "flag"])
    assert d["permitrootlogin"] == "no"
    assert d["ciphers"] == "a,b,c"
    assert d["flag"] == ""


# --- diff -------------------------------------------------------------------

def test_diff_all_categories():
    base = snap("baseline_host.txt")
    cur = snap("current_host.txt")
    items, pkgs, ports = ld.diff_snapshots(base, cur, ld.CATEGORIES)

    changed = {(i["category"], i["item"]): i for i in items}
    # sshd changes
    assert changed[("sshd", "permitrootlogin")]["was"] == "no"
    assert changed[("sshd", "permitrootlogin")]["now"] == "yes"
    assert changed[("sshd", "maxauthtries")]["change"] == "changed"
    # sysctl change
    assert changed[("sysctl", "net.ipv4.ip_forward")]["now"] == "1"
    # file hash change
    assert changed[("files", "/etc/ssh/sshd_config")]["change"] == "changed"
    # user added
    assert changed[("users", "newguy")]["change"] == "added"

    pkg = {(p["change"], p["name"]) for p in pkgs}
    assert ("added", "nmap") in pkg
    assert ("removed", "telnet-server") in pkg

    prt = {(p["change"], p["name"]) for p in ports}
    assert ("opened", "tcp/8080") in prt
    assert ("closed", "tcp/443") in prt


def test_diff_identical_is_empty():
    base = snap("baseline_host.txt")
    items, pkgs, ports = ld.diff_snapshots(base, base, ld.CATEGORIES)
    assert items == [] and pkgs == [] and ports == []


def test_diff_respects_watch_selection():
    base = snap("baseline_host.txt")
    cur = snap("current_host.txt")
    items, pkgs, ports = ld.diff_snapshots(base, cur, ["packages"])
    assert items == [] and ports == []
    assert {p["name"] for p in pkgs} == {"nmap", "telnet-server"}


def test_diff_added_and_removed_keys():
    base = {"sshd": {"a": "1", "b": "2"}}
    cur = {"sshd": {"b": "2", "c": "3"}}
    items, _, _ = ld.diff_snapshots(base, cur, ["sshd"])
    by = {i["item"]: i for i in items}
    assert by["a"]["change"] == "removed" and by["a"]["was"] == "1"
    assert by["c"]["change"] == "added" and by["c"]["now"] == "3"


# --- baseline / report IO ---------------------------------------------------

def test_baseline_roundtrip(tmp_path):
    hs = {"web01": {"hostname": "web01", "distro": "RHEL 9",
                    "snapshot": snap("baseline_host.txt")}}
    bl = ld.build_baseline(hs, ld.CATEGORIES)
    p = tmp_path / "b.json"
    ld.write_json(str(p), bl)
    loaded = ld.load_baseline(str(p))
    assert loaded["hosts"]["web01"]["snapshot"]["sshd"]["permitrootlogin"] == "no"


def test_load_baseline_rejects_wrong_schema(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text(json.dumps({"schema": "nope"}))
    with pytest.raises(ValueError):
        ld.load_baseline(str(p))


def test_pick_golden_single_host():
    bl = ld.build_baseline({"g": {"hostname": "g", "snapshot": snap("baseline_host.txt")}},
                           ld.CATEGORIES)
    gs = ld._pick_golden(bl, None)
    assert gs["sshd"]["permitrootlogin"] == "no"


def test_pick_golden_multi_requires_host():
    bl = ld.build_baseline(
        {"a": {"hostname": "a", "snapshot": snap("baseline_host.txt")},
         "b": {"hostname": "b", "snapshot": snap("current_host.txt")}},
        ld.CATEGORIES)
    with pytest.raises(ValueError):
        ld._pick_golden(bl, None)
    assert ld._pick_golden(bl, "b")["sshd"]["permitrootlogin"] == "yes"


# --- report assembly / xlsx -------------------------------------------------

def _host_report():
    base = snap("baseline_host.txt")
    cur = snap("current_host.txt")
    items, pkgs, ports = ld.diff_snapshots(base, cur, ld.CATEGORIES)
    total = len(items) + len(pkgs) + len(ports)
    return {"host": "web01.hostname.loc", "hostname": "web01.hostname.loc",
            "distro": "RHEL 9.3", "reachable": True, "missing_baseline": False,
            "items": items, "package_changes": pkgs, "port_changes": ports,
            "counts": {"items": len(items), "packages": len(pkgs),
                       "ports": len(ports), "total": total}}


def test_build_report_summary():
    rep = ld.build_report([_host_report()], ld.CATEGORIES, "self")
    s = rep["summary"]
    assert s["hosts_with_drift"] == 1
    assert s["package_changes"] == 2
    assert s["port_changes"] == 2
    assert rep["schema"] == ld.REPORT_SCHEMA


def test_write_report_xlsx_is_formula_clean(tmp_path):
    from xlsx_safe import verify
    rep = ld.build_report(
        [_host_report(),
         {"host": "dead", "reachable": False, "error": "timeout",
          "counts": {"items": 0, "packages": 0, "ports": 0, "total": 0}}],
        ld.CATEGORIES, "self")
    out = tmp_path / "r.xlsx"
    ld.write_report_xlsx(str(out), rep)
    assert verify(str(out)) == {}
    from openpyxl import load_workbook
    names = load_workbook(str(out)).sheetnames
    for s in ("Summary", "Drifted Items", "Package Changes", "Port Changes",
              "Errors", "About"):
        assert s in names


def test_report_neutralizes_formula_injection(tmp_path):
    from xlsx_safe import verify
    base = {"sshd": {"banner": "safe"}}
    cur = {"sshd": {"banner": "=cmd|'/C calc'!A1"}}
    items, pkgs, ports = ld.diff_snapshots(base, cur, ["sshd"])
    hr = {"host": "h", "hostname": "h", "distro": "", "reachable": True,
          "missing_baseline": False, "items": items, "package_changes": pkgs,
          "port_changes": ports,
          "counts": {"items": len(items), "packages": 0, "ports": 0,
                     "total": len(items)}}
    rep = ld.build_report([hr], ["sshd"], "self")
    out = tmp_path / "r.xlsx"
    ld.write_report_xlsx(str(out), rep)
    assert verify(str(out)) == {}


def test_missing_baseline_reported(tmp_path):
    from xlsx_safe import verify
    hr = {"host": "new-host", "hostname": "new-host", "distro": "", "reachable": True,
          "missing_baseline": True, "items": [], "package_changes": [],
          "port_changes": [], "counts": {"items": 0, "packages": 0, "ports": 0,
                                         "total": 0}}
    rep = ld.build_report([hr], ld.CATEGORIES, "self")
    assert rep["summary"]["hosts_missing_baseline"] == 1
    out = tmp_path / "r.xlsx"
    ld.write_report_xlsx(str(out), rep)
    assert verify(str(out)) == {}


# --- collector --------------------------------------------------------------

def test_collect_script_valid_bash():
    import subprocess
    r = subprocess.run(["bash", "-n"], input=ld.build_collect_script(),
                       text=True, capture_output=True)
    assert r.returncode == 0, r.stderr


def test_watch_arg_validation():
    assert ld._watch_arg("sshd,ports") == ["sshd", "ports"]
    with pytest.raises(Exception):
        ld._watch_arg("sshd,bogus")

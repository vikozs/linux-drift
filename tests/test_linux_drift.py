import json
import os
import shutil
import stat
import subprocess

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
    assert ld._golden_key(bl, None) == "g"


def test_pick_golden_multi_requires_host():
    bl = ld.build_baseline(
        {"a": {"hostname": "a", "snapshot": snap("baseline_host.txt")},
         "b": {"hostname": "b", "snapshot": snap("current_host.txt")}},
        ld.CATEGORIES)
    with pytest.raises(ValueError):
        ld._golden_key(bl, None)
    assert ld._golden_key(bl, "b") == "b"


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
    r = subprocess.run(["bash", "-n"], input=ld.build_collect_script(),
                       text=True, capture_output=True)
    assert r.returncode == 0, r.stderr


def test_watch_arg_validation():
    assert ld._watch_arg("sshd,ports") == ["sshd", "ports"]
    with pytest.raises(Exception):
        ld._watch_arg("sshd,bogus")
    with pytest.raises(Exception):
        ld._watch_arg(" , ")


# --- the whole tool against fake hosts --------------------------------------
# A stub ssh runs the real collector in bash, with stub system tools in front
# of PATH. The state of a host is a directory of files the stubs print.

STUBS = {
    "sshd": 'cat "$STATE/sshd"',
    "ss": 'cat "$STATE/ss"',
    "rpm": 'cat "$STATE/rpm"',
    "sysctl": "echo 0",
    "hostname": "echo same-name",
    "getent": 'cat "$STATE/$1"',
}
GOOD = {
    "sshd": "port 22\nport 2022\nallowusers root2\nallowusers zed\npermitrootlogin no\n",
    "ss": "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\ntcp LISTEN 0 128 127.0.0.1:5432 0.0.0.0:*\n",
    "rpm": "bash\nhttpd\n",
    "passwd": "root:x:0:0::/root:/bin/bash\n",
    "group": "root:x:0:\n",
}


class Fleet:
    def __init__(self, tmp, monkeypatch):
        self.tmp = tmp
        bindir = tmp / "bin"
        bindir.mkdir()
        for name, body in STUBS.items():
            (bindir / name).write_text("#!/bin/sh\n" + body + "\n")
            (bindir / name).chmod(0o755)
        (bindir / "ssh").write_text(
            '#!/bin/bash\nfor h; do :; done\nset -- "${@: -2:1}"; h="${1##*@}"\n'
            'export STATE="%s/state/$h"\n'
            '[ -d "$STATE" ] || { echo "ssh: $h: No route to host" >&2; exit 255; }\n'
            '[ -f "$STATE/cut" ] && { bash -s | head -5; exit 0; }\nexec bash -s\n' % tmp)
        (bindir / "ssh").chmod(0o755)
        monkeypatch.setenv("PATH", "%s:%s" % (bindir, os.environ["PATH"]))
        monkeypatch.chdir(tmp)
        (tmp / "etc").mkdir()
        (tmp / "etc" / "shadow").write_text("x")
        monkeypatch.setattr(ld, "WATCH_FILES", [str(tmp / "etc" / "shadow")])
        monkeypatch.setattr(ld, "WATCH_GLOBS", [(str(tmp / "etc" / "sudoers.d"), "*")])
        self.hosts("web01")

    def hosts(self, *names):
        (self.tmp / "hosts").write_text("\n".join(names) + "\n")

    def host(self, name="web01", **state):
        d = self.tmp / "state" / name
        d.mkdir(parents=True, exist_ok=True)
        for k, v in {**GOOD, **state}.items():
            (d / k).write_text(v)

    def down(self, name="web01"):
        shutil.rmtree(self.tmp / "state" / name)

    def capture(self, *a):
        return ld.main(["capture", "-H", "hosts", "-o", "b.json", *a])

    def check(self, *a):
        rc = ld.main(["check", "-H", "hosts", "--baseline", "b.json", *a])
        with open("drift_report.json") as fh:
            self.report = json.load(fh)
        return rc

    def one(self, name="web01"):
        return next(h for h in self.report["hosts"] if h["host"] == name)


@pytest.fixture
def fleet(tmp_path, monkeypatch):
    f = Fleet(tmp_path, monkeypatch)
    f.host()
    return f


def test_no_drift_then_repeated_sshd_keys_and_addresses(fleet):
    assert fleet.capture() == 0
    assert fleet.check() == 0
    fleet.host(sshd=GOOD["sshd"] + "allowusers mallory\n",
               ss=GOOD["ss"].replace("127.0.0.1:5432", "0.0.0.0:5432"))
    assert fleet.check() == 1
    h = fleet.one()
    assert [(i["item"], i["was"], i["now"]) for i in h["items"]] == [
        ("allowusers", "root2 | zed", "mallory | root2 | zed")]
    assert {p["name"] for p in h["port_changes"]} == {
        "tcp/127.0.0.1:5432", "tcp/0.0.0.0:5432"}
    assert stat.S_IMODE(os.stat("b.json").st_mode) == 0o600
    assert stat.S_IMODE(os.stat("drift_report.xlsx").st_mode) == 0o600


def test_new_sudoers_drop_in_is_drift(fleet):
    d = fleet.tmp / "etc" / "sudoers.d"
    d.mkdir()
    assert fleet.capture() == 0
    (d / "10|x").write_text("alice ALL=(ALL) NOPASSWD: ALL\n")
    assert fleet.check() == 1
    assert [(i["item"], i["change"]) for i in fleet.one()["items"]] == [
        (str(d / "10|x"), "added")]


def test_failed_category_is_not_compared_as_empty(fleet, capsys):
    assert fleet.capture() == 0
    os.unlink("state/web01/sshd")
    assert fleet.check() == 3
    h = fleet.one()
    assert h["counts"]["total"] == 0
    assert [n["category"] for n in h["not_checked"]] == ["sshd"]
    assert fleet.capture() == 3
    assert "NOT CAPTURED: sshd" in capsys.readouterr().err


def test_failed_hosts_keep_their_baseline(fleet):
    fleet.host("web02")
    fleet.hosts("web01", "web02")
    assert fleet.capture() == 0
    with open("b.json") as fh:
        before = fh.read()
    fleet.down("web02")
    fleet.host(rpm="bash\n")
    assert fleet.capture() == 3
    b = ld.load_baseline("b.json")["hosts"]
    assert b["web01"]["snapshot"]["packages"] == ["bash"]
    assert b["web02"]["snapshot"]["packages"] == ["bash", "httpd"]
    assert open("b.json.previous").read() == before
    fleet.down()
    with open("b.json") as fh:
        before = fh.read()
    assert fleet.capture() == 3             # nobody answered
    assert open("b.json").read() == before
    (fleet.tmp / "b.json").write_text("{}")  # not ours: leave it alone
    fleet.host()
    assert fleet.capture() == 2
    assert open("b.json").read() == "{}"


def test_interrupted_collector_is_a_failed_host(fleet):
    assert fleet.capture() == 0
    fleet.host(cut="")
    assert fleet.check() == 3
    assert "interrupted" in fleet.one()["error"]


def test_watch_given_to_capture_is_used_by_check(fleet):
    assert fleet.capture("--watch", "sshd,sysctl") == 0
    assert set(ld.load_baseline("b.json")["hosts"]["web01"]["snapshot"]) == {
        "sshd", "sysctl"}
    fleet.host(rpm="bash\n")
    assert fleet.check() == 0
    assert fleet.check("--watch", "packages") == 3
    assert fleet.one()["not_checked"][0]["reason"] == "not in the baseline"


def test_host_written_another_way_and_listed_twice(fleet):
    assert fleet.capture() == 0
    fleet.hosts("admin@web01", "admin@web01")
    assert fleet.check() == 0
    assert [h["host"] for h in fleet.report["hosts"]] == ["admin@web01"]
    fleet.hosts("web03")
    fleet.host("web03")
    assert fleet.check() == 3
    assert fleet.one("web03")["missing_baseline"]


def test_golden_ignores_what_differs_between_equal_hosts(fleet, monkeypatch):
    ss = GOOD["ss"] + "tcp LISTEN 0 1 10.0.0.%d:443 0.0.0.0:*\n"
    fleet.host(ss=ss % 1)
    assert fleet.capture() == 0
    fleet.host("web02", ss=ss % 2)
    fleet.hosts("web02")
    monkeypatch.setattr(ld, "PER_HOST_CONTENT", {str(fleet.tmp / "etc" / "shadow")})
    (fleet.tmp / "etc" / "shadow").write_text("other salt")
    assert fleet.check("--golden-host", "web01") == 0       # implies --golden
    assert fleet.report["baseline_mode"] == "golden"
    fleet.host("web02", ss=GOOD["ss"])
    assert fleet.check("--golden") == 1


def test_unreadable_file_is_reported_not_compared():
    base = {"files": {"/etc/shadow": "0|root|root|" + ld.UNREADABLE}}
    cur = {"files": {"/etc/shadow": "0|root|root|abc"}}
    assert ld.diff_snapshots(base, cur, ["files"])[0] == []
    assert ld.not_checked(base, cur, ["files"])[0]["item"] == "/etc/shadow"
    cur["files"]["/etc/shadow"] = "644|root|root|abc"
    assert len(ld.diff_snapshots(base, cur, ["files"])[0]) == 1


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0,
                    reason="root can read everything")
def test_collector_marks_what_it_cannot_read(fleet):
    (fleet.tmp / "etc" / "sudoers.d").mkdir(mode=0)
    (fleet.tmp / "etc" / "shadow").chmod(0)
    assert fleet.capture() == 3
    files = ld.load_baseline("b.json")["hosts"]["web01"]["snapshot"]["files"]
    assert len(files) == 2
    assert all(v.endswith(ld.UNREADABLE) for v in files.values())


def test_baseline_of_version_1_0_gives_no_false_drift(fleet, capsys):
    (fleet.tmp / "etc" / "shadow").unlink()
    snap = {"sshd": {"port": "22", "allowusers": "zed", "permitrootlogin": "no"},
            "sysctl": {k: "0" for k in ld.SYSCTL_KEYS}, "files": {"/x": "1|a|b|c"},
            "packages": ["bash", "httpd"], "ports": ["tcp/22", "tcp/5432"],
            "users": {"root": "0"}, "groups": {}}
    doc = ld.build_baseline({"web01": {"hostname": "x", "distro": "",
                                       "snapshot": snap}}, ld.CATEGORIES)
    ld.write_json("b.json", doc)
    assert fleet.check("--watch", "sshd,sysctl,packages,ports,users") == 0
    assert "Capture again" in capsys.readouterr().err
    assert fleet.check("--watch", "groups") == 3        # empty then: not captured


def test_report_survives_control_characters_and_names_listed_hosts(fleet, capsys):
    from openpyxl import load_workbook
    assert fleet.capture() == 0
    fleet.host(rpm="bash\nhttpd\nbad\x1b[2Jpkg\n",
               sshd=GOOD["sshd"] + "macs " + "a," * 300 + "\n")
    assert fleet.check() == 1
    wb = load_workbook("drift_report.xlsx")
    for name in ("Summary", "Drifted Items", "Package Changes"):
        rows = list(wb[name].iter_rows(min_row=2, values_only=True))
        assert rows and {r[0] for r in rows} == {"web01"}
    assert wb["Drifted Items"]["F2"].value == "a," * 300      # not cut
    ld.say("x\x1b[2J")
    assert "\x1b" not in capsys.readouterr().err


def test_expected_errors_are_one_line(fleet, capsys):
    assert ld.main(["check", "-H", "hosts", "--baseline", "missing"]) == 2
    assert ld.main(["capture", "-H", "missing"]) == 2
    assert ld.main(["report", "--report", "missing"]) == 2
    err = capsys.readouterr().err
    assert err.count("error: ") == 3 and "Traceback" not in err

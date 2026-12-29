"""Private history and reports. All files and links are inside pytest's temporary directories."""
import json
import os
from pathlib import Path
import stat

import pytest

import netaudit_core as core
import netaudit_exposure as exposure
import netaudit_server as srv
import netaudit_storage as storage

SCAN = {"id": "test-1", "name": "Office", "targets": ["192.0.2.10"], "target_key": "192.0.2.10",
        "date": "2026-01-02 03:00", "started": "2026-01-02T03:00:00", "duration": 5,
        "hosts": [], "findings": [], "params": {}}


def mode(path):
    return stat.S_IMODE(path.stat().st_mode)


@pytest.fixture
def data(tmp_path, monkeypatch):
    folder = tmp_path / "netaudit"
    for var, name in (("DATA_DIR", ""), ("SCAN_DIR", "scans"), ("RAW_DIR", "raw"),
                      ("PROFILES", "profiles.json"), ("SETTINGS", "settings.json")):
        monkeypatch.setattr(core, var, str(folder / name))
    monkeypatch.setitem(srv.CFG, "langs", ["en", "pl"])
    monkeypatch.setitem(srv.CFG, "reports", str(folder / "reports"))
    return folder


def test_create_and_rewrite_with_permissive_umask(tmp_path):
    parent = tmp_path / "reports"
    path = parent / "scan.json"
    old = os.umask(0)
    try:
        for i in range(2):
            with storage.writer(path) as f:
                assert stat.S_IMODE(os.fstat(f.fileno()).st_mode) == 0o600
                f.write(str(i))
            assert mode(parent) == 0o700 and mode(path) == 0o600
            assert path.read_text() == str(i)
            if not i:
                path.chmod(0o644)
                parent.chmod(0o755)
    finally:
        os.umask(old)


@pytest.mark.parametrize("kind", ["symlink", "hardlink"])
def test_writing_replaces_entry_not_target(tmp_path, kind):
    other = tmp_path / "other"
    other.write_text("unchanged")
    other.chmod(0o644)
    dest = tmp_path / "report" / "changes.txt"
    dest.parent.mkdir()
    if kind == "symlink":
        dest.symlink_to(other)
    else:
        os.link(other, dest)
    with storage.writer(dest) as f:
        f.write("report")
    assert other.read_text() == "unchanged" and mode(other) == 0o644
    assert not dest.is_symlink() and dest.read_text() == "report"


def test_reject_parent_symlink_before_writing(tmp_path, data):
    other = tmp_path / "outside"
    other.mkdir(mode=0o755)
    link = data / "reports" / "Office"
    link.parent.mkdir(parents=True)
    link.symlink_to(other, target_is_directory=True)
    with pytest.raises(OSError):
        srv.write_reports(SCAN, [SCAN])
    assert not list(other.iterdir())


@pytest.mark.parametrize("sid", [None, 3, "", ".", "..", "../outside", "/absolute", "a/b", "abc\n", "a\\b"])
def test_reject_non_identifiers(data, sid):
    assert not core.delete_scan(sid)
    with pytest.raises(ValueError):
        core.save_scan(dict(SCAN, id=sid))


def test_delete_raw_never_follows_link(data):
    other = data.parent / "other"
    other.mkdir()
    (other / "file").write_text("ok")
    (data / "raw").mkdir(parents=True)
    (data / "raw" / "ok").symlink_to(other)
    core.save_scan(dict(SCAN, id="ok"))
    assert core.delete_scan("ok")
    assert (other / "file").read_text() == "ok"
    assert not (data / "scans" / "ok.json").exists()


def test_legacy_files_without_changing_external_links(data):
    root = data / "raw"
    scan = root / "scan"
    scan.mkdir(parents=True)
    output = scan / "scan.log"
    other = data.parent / "other"
    for p in (output, other):
        p.write_text("test data")
        p.chmod(0o644)
    (scan / "link").symlink_to(other)
    storage.secure_tree(root, depth=1)
    assert mode(root) == mode(scan) == 0o700
    assert mode(output) == 0o600 and mode(other) == 0o644


def test_saving_history_locks_retained_files(data):
    scans = data / "scans"
    scans.mkdir(parents=True)
    old = scans / "previous.json"
    old.write_text('{"id":"previous"}')
    old.chmod(0o644)
    scans.chmod(0o755)
    core.save_scan({"id": "current"})
    assert mode(scans) == 0o700
    assert {mode(p) for p in (old, scans / "current.json")} == {0o600}


def test_skip_forged_records_and_prune_valid_scan(data):
    scans, raw = data / "scans", data / "raw"
    scans.mkdir(parents=True)
    raw.mkdir()
    out = data / "outside"
    out.mkdir()
    marker = out / "marker"
    marker.write_text("unchanged")
    for filename, sid in [("bad", "../outside"), ("other", "ok"), ("ok", "ok")]:
        (scans / (filename + ".json")).write_text(json.dumps(dict(SCAN, id=sid)))
    (raw / "ok").mkdir()
    assert [s["id"] for s in core.list_scans()] == ["ok"]
    core.save_scan(dict(SCAN, id="new", started="2026-01-03T03:00:00"))
    assert srv.prune(SCAN["target_key"], 1) == 1
    assert marker.read_text() == "unchanged"
    assert not (raw / "ok").exists() and not (scans / "ok.json").exists()


def test_log_and_profile_permissions(data):
    job = core.ScanJob({"targets": ["192.0.2.1"]}, False, lambda *_: None, lambda *_: None, lambda *_: None)
    job._save_log()
    core.save_settings({"lang": "pl"})
    core.save_profiles([])
    assert mode(data / "raw") == mode(data / "raw" / job.id) == 0o700
    assert mode(data / "raw" / job.id / "scan.log") == 0o600
    assert mode(data / "settings.json") == mode(data / "profiles.json") == 0o600


def test_private_reports_and_no_retained_secrets(data):
    base = data / "reports" / "Office" / "2026-01-02_030000"
    base.mkdir(parents=True)
    other = data.parent / "outside"
    other.write_text("unchanged")
    for name in ("scan.json", "changes.txt", "Office_2026-01-02_0300_en.html"):
        (base / name).symlink_to(other)
    body = "DB_PASSWORD=first;SECRET_TAIL\nAPP_KEY=SECRET_KEY\nDATABASE_URL=postgres://x:SECRET_URL@example.com"
    evidence = exposure.evidence("https://example.com/.env", dict(status=200, data=body.encode(),
                                                                body=body, ctype="text/plain"))
    f = dict(ip=SCAN["targets"][0], hostname="example.com", port="443/tcp", title="test", sev="INFO", detail="",
             evidence=[evidence])
    scan = dict(SCAN, findings=[f])
    core.save_scan(scan)
    folder, paths, _, summary = srv.write_reports(scan, [scan])
    assert Path(folder) == base and (base.parent / "latest").resolve() == base
    assert other.read_text() == "unchanged"
    for d in (data, data / "reports", base.parent, base):
        assert mode(d) == 0o700
    for p in [base / "scan.json", Path(summary), data / "scans" / "test-1.json", *map(Path, paths)]:
        assert mode(p) == 0o600 and not p.is_symlink()
        assert "SECRET_" not in p.read_text()
    assert "DB_PASSWORD" in Path(paths[0]).read_text()


def test_masked_configuration_is_absent_from_history_and_both_report_languages(data):
    bodies = ["SetEnv APP_TOKEN private-example", "php_value mysql.default_password private-example",
              "<?php mysqli_connect('db', 'user', 'private-example');",
              "database:\n  password: |-\n    private-example\n    second-line"]
    evidence = [exposure.evidence("https://example.com/config", dict(status=200, data=body.encode(),
                                                                    body=body, ctype="text/plain"))
                for body in bodies]
    f = dict(ip=SCAN["targets"][0], hostname="example.com", port="443/tcp", title="test", sev="INFO", detail="",
             evidence=evidence)
    scan = dict(SCAN, findings=[f])
    core.save_scan(scan)
    base, paths, _, summary = srv.write_reports(scan, [scan])
    assert len(paths) == 2
    for p in (data / "scans" / "test-1.json", Path(base) / "scan.json", Path(summary), *map(Path, paths)):
        text = p.read_text()
        assert "private-example" not in text and "second-line" not in text
    assert all(exposure.MASK in Path(p).read_text() for p in paths)


@pytest.mark.parametrize("old_mask", [False, True])
def test_masked_comparison_does_not_copy_old_evidence(data, old_mask):
    f = dict(ip=SCAN["targets"][0], hostname="example.com", port="443/tcp", title="Example", sev="INFO",
             detail="old-private", verify=["old-private"], evidence=[{"snippet": "old-private"}])
    core.save_scan(dict(SCAN, params={"redact": old_mask}, findings=[f]))
    current = dict(SCAN, id="next-scan", started="2026-01-03T03:00:00")
    core.compare_with_previous(current)
    assert current["resolved"][0]["title"] == "Example"
    assert "old-private" not in str(current)
    core.save_scan(current)
    folder, paths, _, summary = srv.write_reports(current)
    for path in [Path(folder) / "scan.json", Path(summary), data / "scans" / "next-scan.json", *map(Path, paths)]:
        assert "old-private" not in path.read_text()
    assert "old-private" in core.load_scan("test-1")["findings"][0]["detail"]


def test_migrate_other_retained_report_directories(data):
    other = data / "reports" / "Other" / "2025-01-02_030000"
    other.mkdir(parents=True)
    (other / "scan.json").write_text("{}")
    (other / "scan.json").chmod(0o644)
    for path in (data, other.parent.parent, other.parent, other):
        path.chmod(0o755)
    srv.write_reports(SCAN, [SCAN])
    for path in (data, other.parent.parent, other.parent, other):
        assert mode(path) == 0o700
    assert mode(other / "scan.json") == 0o600


@pytest.mark.parametrize("kind", ["file", "dir", "symlink", "fifo", "hardlink"])
def test_profile_reads_refuse_untrusted_files(data, kind):
    data.mkdir()
    original = data.parent / "other.json"
    original.write_text('[{"name":"other"}]')
    original.chmod(0o644)
    file = data / "profiles.json"
    if kind == "file":
        file.write_text('[{"name":"local"}]')
        file.chmod(0o644)
    elif kind == "dir":
        file.mkdir()
    elif kind == "symlink":
        file.symlink_to(original)
    elif kind == "fifo":
        os.mkfifo(file)
    else:
        os.link(original, file)
    profiles = core.load_profiles()
    if kind == "file":
        assert profiles == [{"name": "local"}]
        assert mode(file) == 0o600
    else:
        assert profiles == []
    assert mode(original) == 0o644


def test_scan_lock_rejects_non_files_and_leaves_link_target_intact(data, monkeypatch):
    monkeypatch.setitem(srv.CFG, "data", str(data))
    data.mkdir()
    file = data / "scan.lock"
    original = data.parent / "untouched"
    original.write_text("unchanged")
    file.symlink_to(original)
    with pytest.raises(OSError):
        with srv.ScanLock():
            pytest.fail("unexpected acquired lock")
    assert original.read_text() == "unchanged"
    file.unlink()
    os.mkfifo(file)
    with pytest.raises(OSError):
        srv.ScanLock()
    file.unlink()
    with srv.ScanLock():
        assert file.read_text() == str(os.getpid())
        assert mode(file) == 0o600
        with pytest.raises(SystemExit):
            with srv.ScanLock(wait=False):
                pytest.fail("unexpected concurrent acquisition")


def test_report_cli_explicit_directory(data):
    import subprocess
    import sys

    core.save_scan(SCAN)
    dest = data.parent / "out"
    cmd = [sys.executable, srv.__file__, "--config", str(data / "none.json"), "--lang", "en", "--data", str(data),
           "report", SCAN["id"], "--out", str(dest)]
    dest.mkdir()
    dest.chmod(0o755)
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    assert result.returncode != 0 and "private report directory" in result.stderr and "Traceback" not in result.stderr
    assert mode(dest) == 0o755 and not list(dest.iterdir())
    dest.chmod(0o700)
    original = data.parent / "original"
    original.write_text("unchanged")
    (dest / "scan.json").symlink_to(original)
    subprocess.run(cmd, capture_output=True, text=True, timeout=20, check=True, umask=0o022)
    assert original.read_text() == "unchanged"
    assert not (dest / "scan.json").is_symlink()
    assert json.loads((dest / "scan.json").read_text()) == SCAN
    assert len(list(dest.glob("*.html"))) == 1
    assert all(mode(p) == 0o600 for p in dest.iterdir())


def test_explicit_report_directory_keeps_its_read_only_mode(tmp_path):
    folder = tmp_path / "read-only"
    folder.mkdir()
    folder.chmod(0o500)
    try:
        with pytest.raises(PermissionError):
            srv.write_reports(SCAN, [SCAN], dest=folder)
        assert not list(folder.iterdir()) and mode(folder) == 0o500
    finally:
        folder.chmod(0o700)


def test_custom_report_root_cannot_be_replaced_by_other_users(data, monkeypatch):
    folder = data.parent / "custom"
    folder.mkdir()
    monkeypatch.setitem(srv.CFG, "reports", str(folder))
    folder.chmod(0o775)
    with pytest.raises(PermissionError):
        srv.write_reports(SCAN, [SCAN])
    assert not list(folder.iterdir()) and mode(folder) == 0o775
    folder.chmod(0o755)
    base, paths, _, _ = srv.write_reports(SCAN, [SCAN])
    assert mode(folder) == 0o755
    assert mode(Path(base)) == mode(Path(base).parent) == 0o700
    assert all(mode(Path(path)) == 0o600 for path in paths)


@pytest.mark.parametrize("redact", [True, False])
def test_external_jsonl_output_stays_in_private_raw_directory(data, redact):
    """Simulate a tool writing a raw file and repeating the result on its console."""
    import sys

    job = core.ScanJob({"targets": ["192.0.2.1"], "redact": redact}, False,
                       lambda *_: None, lambda *_: None, lambda *_: None)
    raw = Path(job.raw)
    storage.private_dir(raw)
    tool = data.parent / "tool.py"
    tool.write_text('import sys\n'
                    'with open(sys.argv[-1], "w") as f:\n'
                    '    f.write("private-extractor-value")\n'
                    'print("private-extractor-value")\n'
                    'print("private-tail", end="")\n')
    output = raw / "results.jsonl"
    old = os.umask(0o022)
    try:
        assert job._exec("local", [sys.executable, str(tool), "-jsonl", str(output)]) == 0
    finally:
        os.umask(old)
    assert mode(output) == 0o600 and output.read_text() == "private-extractor-value"
    log = Path(job._save_log())
    assert mode(log) == 0o600
    for value in ("private-extractor-value", "private-tail"):
        assert (value in log.read_text()) != redact


@pytest.mark.parametrize("broken", [{"findings": [None]}, {"findings": [{}]}, {"started": "invalid"},
                                     {"hosts": [None]}, {"targets": [None]},
                                     {"hosts": [{"ip": "192.0.2.1", "ports": [{}]}]}])
def test_bad_history_does_not_break_comparisons_or_count_towards_retention(data, broken):
    core.save_scan(SCAN)
    invalid = dict(SCAN, id="partial", started="2026-01-03T03:00:00")
    invalid.update(broken)
    path = data / "scans" / "partial.json"
    path.write_text(json.dumps(invalid))
    current = dict(SCAN, id="next-scan", started="2026-01-04T03:00:00")
    core.compare_with_previous(current)
    assert current["compared_to"]["id"] == SCAN["id"]
    core.save_scan(current)
    assert srv.prune(current["target_key"], 2) == 0
    assert path.is_file()
    assert (data / "scans" / (SCAN["id"] + ".json")).is_file()


def test_legacy_history_can_use_the_timestamp_as_its_display_date(data):
    previous = SCAN.copy()
    del previous["date"]
    core.save_scan(previous)
    assert core.load_scan(previous["id"])["date"] == SCAN["date"]

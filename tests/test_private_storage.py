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

"""Table columns in the GUI: resizable, movable and remembered. Needs GTK 3 and a display (skipped otherwise)."""
import json

import netaudit_core as core
import pytest

gi = pytest.importorskip("gi", exc_type=ImportError)
try:
    gi.require_version("Gtk", "3.0")
    from gi.repository import Gio, Gtk
    if not Gtk.init_check()[0]:
        raise ValueError("no display")
except (ValueError, ImportError) as e:
    pytest.skip(f"GTK 3 is not available: {e}", allow_module_level=True)

import netaudit_gui as gui  # noqa: E402


@pytest.fixture(scope="module")
def app():
    a = Gtk.Application(flags=Gio.ApplicationFlags.NON_UNIQUE)
    a.register()
    return a


@pytest.fixture
def window(app, tmp_path, monkeypatch):
    for mod in (core, gui):
        for name, value in (("DATA_DIR", tmp_path), ("SETTINGS", tmp_path / "settings.json"),
                            ("SCAN_DIR", tmp_path / "scans"), ("RAW_DIR", tmp_path / "raw"),
                            ("PROFILES", tmp_path / "profiles.json")):
            if hasattr(mod, name):
                monkeypatch.setattr(mod, name, str(value))
    opened = []

    def make():
        opened.append(gui.MainWindow(app))
        return opened[-1]
    yield make
    for w in opened:
        w.destroy()


def test_zone_over_limit_is_rejected_before_starting_a_job(window, monkeypatch):
    pytest.importorskip("dns")
    w = window()
    errors = []
    monkeypatch.setattr(w, "error", errors.append)
    monkeypatch.setattr(gui.sd, "MAX_NAMES", 1)
    monkeypatch.setattr(gui, "save_settings", lambda *a, **k: pytest.fail("unexpected save"))
    w.d_domain.set_text("example.com")
    w.set_domain_file(("test.zone", "$TTL 3600\none IN A 192.0.2.1\ntwo IN A 192.0.2.2\n"))
    w.on_domain_search()
    assert len(errors) == 1 and not w.d_job


def test_every_table_column_can_be_resized_and_moved(window):
    w = window()
    assert len(w.tables) == 8
    for view, cols in w.tables.values():
        assert list(cols.values()) == view.get_columns()
        for c in cols.values():
            assert c.get_resizable() and c.get_reorderable() and c.get_min_width() <= 40


def test_broken_profile_keeps_valid_rows_and_current_form(window, monkeypatch):
    good = {"id": "good", "name": "A", "params": {"targets": ["192.0.2.1"]}}
    bad = {"id": "bad", "name": "B", "params": {"targets": [None]}}
    core.save_profiles([good, bad])
    w = window()
    errors = []
    monkeypatch.setattr(w, "error", errors.append)
    first, second = w.profiles.get_children()
    w.on_profile_row(w.profiles, first)
    w.on_profile_row(w.profiles, second)
    assert errors and w.current_profile == good
    assert w.e_targets.get_text() == "192.0.2.1"
    assert core.load_profiles() == [good, bad]


def test_layout_is_restored_and_other_settings_stay(window, tmp_path):
    (tmp_path / "settings.json").write_text(json.dumps({"lang": "pl"}), encoding="utf-8")
    w = window()
    view, cols = w.tables["findings"]
    cols["title"].set_fixed_width(150)
    view.move_column_after(cols["detail"], None)
    w.save_columns()
    saved = json.loads((tmp_path / "settings.json").read_text(encoding="utf-8"))
    assert saved["lang"] == "pl" and list(saved["columns"]) == ["findings"]

    view, cols = window().tables["findings"]
    assert cols["title"].get_fixed_width() == 150
    assert view.get_columns()[0] is cols["detail"] and len(view.get_columns()) == 7


def test_closing_the_window_does_not_store_a_broken_layout(window, tmp_path):
    w = window()
    w.destroy()
    w.save_columns()
    path = tmp_path / "settings.json"
    if path.exists():
        for table in json.loads(path.read_text(encoding="utf-8")).get("columns", {}).values():
            assert len(table["order"]) > 3


@pytest.mark.parametrize("checks", [(False,), (True, False), (True, True)])
def test_grant_rechecks_system_path_before_invoking_pkexec(monkeypatch, checks):
    from types import SimpleNamespace

    errors, requests = [], []
    results = iter(checks)
    monkeypatch.setattr(core, "trusted_nmap", lambda: next(results))
    monkeypatch.setattr(gui.threading, "Thread", lambda target, daemon: SimpleNamespace(start=target))
    monkeypatch.setattr(gui.GLib, "idle_add", lambda fn, rc: fn(rc))
    monkeypatch.setattr(gui.subprocess, "run",
                        lambda cmd: requests.append(cmd) or SimpleNamespace(returncode=0))
    stub = SimpleNamespace(error=errors.append, refresh_privileges=lambda: None, privileged=True)
    gui.MainWindow.on_grant_caps(stub, None, None)
    if all(checks):
        assert requests == [["/usr/bin/pkexec", "/usr/sbin/setcap", gui.CAPS, "/usr/bin/nmap"]]
        assert not errors
    else:
        assert not requests
        assert errors

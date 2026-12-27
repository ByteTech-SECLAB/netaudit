"""Feed sizes are checked independently of HTTP headers and gzip ratios."""
import gzip
import io
import json
import sqlite3

import pytest

import netaudit_cvedb as db


class Response(io.BytesIO):
    def __init__(self, data, size=None):
        super().__init__(data)
        self.headers = {} if size is None else {"Content-Length": str(size)}
        self.requested = []

    def read(self, n=-1):
        assert n > 0
        self.requested.append(n)
        return super().read(n)


@pytest.mark.parametrize("size", [None, 0, 1, 200])
def test_download_enforces_actual_bytes(tmp_path, monkeypatch, size):
    response = Response(b"a" * 200, size)
    monkeypatch.setattr(db.urllib.request, "urlopen", lambda *a, **k: response)
    monkeypatch.setattr(db, "MAX_DOWNLOAD", 100)
    dest = tmp_path / "feed"
    with pytest.raises(ValueError, match="limit"):
        db._download("https://example.com/data", dest, lambda *a: None, "test", lambda: False)
    assert not dest.exists() or dest.stat().st_size <= 100
    assert response.requested == ([] if size == 200 else [101])


def test_small_feed_and_bounds(tmp_path, monkeypatch):
    path = tmp_path / "feed.gz"
    data = {"vulnerabilities": [{"cve": {"id": "test", "description": "ą" * 20}}]}
    raw = json.dumps(data, ensure_ascii=False).encode()
    path.write_bytes(gzip.compress(raw))
    monkeypatch.setattr(db, "MIB", 7)
    assert list(db.iter_feed(path)) == data["vulnerabilities"]
    monkeypatch.setattr(db, "MAX_NVD", len(raw) - 1)
    with pytest.raises(ValueError, match="limit"):
        list(db.iter_feed(path))


@pytest.mark.parametrize("value", ['{"padding":"' + "a" * 100, '{"vulnerabilities":[{"data":"' + "b" * 100])
def test_unterminated_header_or_entry_cannot_grow(tmp_path, monkeypatch, value):
    path = tmp_path / "feed.gz"
    path.write_bytes(gzip.compress(value.encode()))
    monkeypatch.setattr(db, "MAX_HEADER", 32)
    monkeypatch.setattr(db, "MAX_ENTRY", 32)
    with pytest.raises(ValueError, match="limit"):
        list(db.iter_feed(path))


def test_optional_feed_size_failure_preserves_previous_data(tmp_path, monkeypatch):
    con = sqlite3.connect(":memory:")
    con.executescript(db.SCHEMA)
    con.executescript("""
    INSERT INTO epss VALUES ('old',0,0);
    INSERT INTO kev VALUES ('old','','','');
    INSERT INTO eol VALUES ('example','old','','');
    """)
    epss = b"cve,epss,percentile\n" + b"test,0,0\n" * 50
    responses = iter([gzip.compress(epss), b" " * 128 + b'{"vulnerabilities":[]}', b" " * 128 + b"[]"])
    monkeypatch.setattr(db.urllib.request, "urlopen", lambda *a, **kw: Response(next(responses)))
    monkeypatch.setattr(db, "EPSS_URLS", ["https://example.com/epss"])
    monkeypatch.setattr(db, "EOL_SLUGS", ["example"])
    for key in ["MAX_EPSS", "MAX_KEV", "MAX_EOL"]:
        monkeypatch.setattr(db, key, 64)
    for importer in [db._import_epss, db._import_kev, db._import_eol]:
        importer(con, tmp_path, lambda *a: None, lambda: False, lambda s: None)
    for query in ["SELECT cve FROM epss", "SELECT cve FROM kev", "SELECT cycle FROM eol"]:
        assert con.execute(query).fetchall() == [("old",)]
    con.close()

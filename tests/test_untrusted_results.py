"""Remote metadata must never discard the rest of a scan."""
import io
import json
import sqlite3

import pytest

import netaudit_core as core
import netaudit_cvedb as cdb
import netaudit_exposure as exposure
import netaudit_fingerprint as fp

LONG = "9" * 5000
HOST = {"ip": "192.0.2.1", "hostname": "example.com", "ports": []}


def test_long_build_numbers_become_unknown():
    assert fp._exchange_eol("15.1." + LONG) is None
    assert fp._exchange_eol("15.1.1234")
    rule = fp.RULES_BY_ID["roundcube"]
    assert fp._transform(rule, LONG) is None
    assert fp._transform(rule, "10501") == "1.5.1"
    assert exposure.detect_js_libs([("/jquery-1.2." + LONG + ".js", "")]) == []


@pytest.mark.parametrize("a,b,result", [
    ("1.02", "1.2", 0), ("2.0", "10.0", -1), ("1.0rc1", "1.0", -1),
    ("7.4p1", "7.4", 1), ("3.0." + LONG, "3.0.1", 1),
])
def test_numeric_tokens(a, b, result):
    assert cdb.vercmp(a, b) == result
    assert cdb.vercmp(b, a) == -result


@pytest.mark.parametrize("data", [
    [], [1], {"ports": [1, "a"]}, {"ports": [True]}, {"ports": [65536]}, {"cpes": 2},
    {"tags": "tag"}, {"vulns": [{}]}, {"cpes": ["\ud800"]}, {"_error": {"x": 1}},
])
def test_invalid_metadata_is_unavailable(data):
    [finding] = fp.shodan_findings(HOST, data, None)
    assert finding["title"] == "Shodan: brak odpowiedzi"
    assert isinstance(finding["detail"], str)


def test_lookup_does_not_read_unbounded_data(monkeypatch):
    monkeypatch.setattr(fp, "INTERNETDB_LIMIT", 15)
    stream = io.BytesIO(b'{"ports":[80]}  ' + b" " * 100)
    monkeypatch.setattr(fp.urllib.request, "urlopen", lambda *a, **k: stream)
    assert "_error" in fp.shodan_lookup(HOST["ip"])
    assert stream.closed


@pytest.mark.parametrize("bad", [True, False])
def test_save_two_hosts_with_local_db(tmp_path, monkeypatch, bad):
    ips = ["192.0.2.1", "192.0.2.2"]
    monkeypatch.setattr(core, "SCAN_DIR", str(tmp_path / "scans"))
    monkeypatch.setattr(core, "RAW_DIR", str(tmp_path / "raw"))
    path = tmp_path / "local.sqlite"
    with sqlite3.connect(path) as con:
        con.executescript(cdb.SCHEMA + cdb.INDEXES)
        con.execute("INSERT INTO cpe_match(cve, product, version) VALUES ('CVE-2000-0001','jquery','3.0.1')")
        con.execute("INSERT INTO cve(id,score) VALUES ('CVE-2000-0001',9.0)")
    con.close()
    cls = cdb.CveDB
    monkeypatch.setattr(cdb, "CveDB", lambda: cls(path))
    monkeypatch.setattr(cdb, "info", lambda: {"synced": "2026-01-01"})
    monkeypatch.setattr(core.na, "is_public", lambda ip: True)
    xml = tmp_path / "fixture.xml"
    xml.write_text("<nmaprun>" + "".join(
        f'<host><status state="up"/><address addr="{ip}" addrtype="ipv4"/><ports>'
        '<port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port></ports></host>'
        for ip in ips) + "</nmaprun>")
    monkeypatch.setattr(core.ScanJob, "build_phases", lambda self: [("fixture", [], str(xml))])
    monkeypatch.setattr(core.ScanJob, "_exec", lambda *args: 0)

    def fetch(url):
        version = LONG if bad and ips[0] in url else "1"
        return {"headers": {"x-owa-version": "15.1." + version}, "status": 200, "title": "", "url": url,
                "body": f'<script src="https://cdn.example.com/jquery-3.0.{version}.js"></script>'}

    monkeypatch.setattr(fp, "fetch", fetch)
    monkeypatch.setattr(exposure, "fetch", fetch)
    monkeypatch.setattr(exposure, "raw", lambda *a, **k: None)
    monkeypatch.setattr(fp.urllib.request, "urlopen", lambda req, **kw: io.BytesIO(
        b'{"ports":[80,"x"]}' if bad and ips[0] in req.full_url else b'{"ports":[80]}'))
    params = dict(name="test", targets=ips, shodan=True, cve_source="local", min_cvss=0)
    result = {}
    job = core.ScanJob(params, False, lambda s: None, lambda *a: None,
                       lambda scan, err: result.update(scan=scan, err=err))
    job.run()
    assert result["err"] is None
    saved = json.loads((tmp_path / "scans" / (job.id + ".json")).read_text())
    assert len(saved["hosts"]) == 2 and LONG not in str(saved)
    for ip in ips:
        titles = [f["title"] for f in saved["findings"] if f["ip"] == ip]
        assert "Rozpoznany produkt" in titles or any("Serwer poczty" in t for t in titles)
        invalid = bad and ip == ips[0]
        assert ("Shodan: brak odpowiedzi" in titles) == invalid
        assert ("Przestarzała biblioteka JS z podatnościami" in titles) != invalid

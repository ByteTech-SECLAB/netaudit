"""Only loopback servers and in-memory responses."""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import netaudit_exposure as ex
import netaudit_fingerprint as fp


@pytest.fixture(scope="module", params=[False, True], ids=["http", "https"])
def transport(request, tmp_path_factory):
    import shutil
    import ssl
    import subprocess

    if not request.param:
        return None
    openssl = shutil.which("openssl")
    if not openssl:
        pytest.skip("local HTTPS test needs openssl")
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    folder = tmp_path_factory.mktemp("tls")
    key, cert = folder / "key", folder / "cert"
    subprocess.run([openssl, "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-keyout", key,
                    "-out", cert, "-days", "1", "-subj", "/CN=app.example.com"],
                   check=True, capture_output=True, timeout=15)
    tls.load_cert_chain(cert, key)
    return tls


@pytest.fixture
def web_server(monkeypatch):
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    servers = []

    def start(routes, tls=None):
        seen = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.path)
                response = routes.get(self.path, (404, {}, b""))
                if callable(response):
                    response(self)
                    return
                status, headers, body = response
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        if tls:
            srv.socket = tls.wrap_socket(srv.socket, server_side=True)
        servers.append(srv)
        threading.Thread(target=srv.serve_forever, args=(.02,), daemon=True).start()
        scheme = "https" if tls else "http"
        return f"{scheme}://127.0.0.1:{srv.server_port}", seen

    yield start
    for srv in servers:
        srv.shutdown()
        srv.server_close()


@pytest.mark.parametrize("codec", ["utf-8", "idna", "not-a-charset", "base64"])
def test_charset_cannot_suppress_results(web_server, codec):
    base, seen = web_server({
        "/": (200, {"Content-Type": f"text/html; charset={codec}"}, b"<title> Apache\nTomcat </title>Apache Tomcat"),
        "/.env": (200, {}, b"DB_PASSWORD=sample"),
    })
    assert fp.fetch(base)["title"] == "Apache Tomcat"
    assert fp.fingerprint_url(base)[0]["rule"] == "tomcat"
    assert any(".env" in f["title"] for f in ex.check(base))
    assert "/.env" in seen


def test_repeated_unclosed_tags_and_banner_prefixes(web_server):
    base, _ = web_server({"/": (200, {}, b"<title>" * 32000 + b"mikrotik.com/" * 20000)})
    response = fp.fetch(base)
    assert response["title"] == ""
    rule = fp.RULES_BY_ID["mikrotik"]
    assert not fp._match(rule, response)
    assert fp._match(rule, dict(response, body="mikrotik.com/software/routeros"))


def test_redirect_scope(web_server):
    other, outside = web_server({"/": (200, {}, b"<title>Other</title>")})
    base, seen = web_server({
        "/": (302, {"Location": other + "/"}, b""),
        "/safe": (302, {"Location": "/ok"}, b""),
        "/ok": (200, {}, b"same origin"),
        "/app.js": (302, {"Location": other + "/"}, b""),
    })
    assert fp.fetch(base)["status"] == 302
    assert fp.fetch(base + "/safe")["body"] == "same origin"
    assert ex.raw(base + "/safe")["status"] == 302
    assert not fp.fingerprint_url(base)
    assert not ex.check(base)
    ex.scan_client_code(base, '<script src="/app.js"></script>')
    assert "/app.js" in seen and not outside


@pytest.mark.parametrize("fetch", [fp.fetch, ex.raw])
@pytest.mark.parametrize("phase", ["headers", "body", "error", "chunked"])
def test_elapsed_timeout_covers_whole_response(fetch, phase, web_server, transport):
    import time

    def slow(handler):
        start = b"HTTP/1.1 200 OK\r\n"
        if phase == "error":
            start = b"HTTP/1.1 404 Not Found\r\n"
        if phase == "chunked":
            start += b"Transfer-Encoding: chunked\r\n\r\n"
        elif phase != "headers":
            start += b"Content-Length: 40\r\n\r\n"
        try:
            handler.wfile.write(start)
            for _ in range(40):
                handler.wfile.write(b"x")
                time.sleep(.04)
        except OSError:
            pass

    base, _ = web_server({"/": slow}, transport)
    start = time.monotonic()
    assert fetch(base, timeout=.2) is None
    assert time.monotonic() - start < 1


@pytest.mark.parametrize("module", ["fingerprint", "exposure"])
def test_cancel_before_first_response(web_server, module, transport):
    import time
    arrived = threading.Event()
    release = threading.Event()

    def hold(handler):
        arrived.set()
        release.wait(3)

    base, seen = web_server({"/": hold}, transport)
    hosts = {"one": {"ip": "127.0.0.1", "ports": []}}
    endpoints = lambda h: [(80, [base])]  # noqa: E731
    start = time.monotonic()
    try:
        if module == "fingerprint":
            fp.fingerprint_hosts(hosts, endpoints, cancelled=arrived.is_set)
        else:
            ex.check_hosts(hosts, {}, endpoints, lambda ip: False, cancelled=arrived.is_set)
        assert arrived.is_set() and time.monotonic() - start < 1.5
        assert seen == ["/"]
    finally:
        release.set()


@pytest.mark.parametrize("module", ["fingerprint", "exposure"])
def test_address_deadline_ends_active_read(web_server, module, transport, monkeypatch):
    import time
    import netaudit_net as net

    release = threading.Event()
    monkeypatch.setattr(net, "WEB_IP_SECONDS", 0.4)
    base, seen = web_server({"/": lambda handler: release.wait(4)}, transport)
    hosts = {"one": {"ip": "127.0.0.1", "ports": []}}
    partial, log = [], []
    budget = net.WebBudget(log.append, lambda: partial.append(True))

    def endpoints(host):
        return [(80, [base]), (8080, [base + "/next"])]

    start = time.monotonic()
    try:
        if module == "fingerprint":
            fp.fingerprint_hosts(hosts, endpoints, workers=1, budget=budget)
        else:
            ex.check_hosts(hosts, {}, endpoints, lambda ip: False, workers=1, budget=budget)
        assert time.monotonic() - start < 2
        assert seen == ["/"] and partial == [True]
        assert len(log) == 1 and log[0].endswith("127.0.0.1")
    finally:
        release.set()


def test_script_scope(web_server, tmp_path):
    other, outside = web_server({"/": (200, {}, b"<title>Other</title>")})
    fn = tmp_path / "example.js"
    fn.write_text("test data")
    base, seen = web_server({"/app.js": (302, {"Location": other + "/"}, b"")})
    assert fp.fetch(fn.as_uri()) is None and ex.raw(fn.as_uri()) is None
    refs = [other, other.removeprefix("http:"), fn.as_uri(), "ftp://example.com/a", "http://[",
            base.replace("http:", "https:"), base.replace("//", "//user@"), "/app.js", "/app.js#two"]
    body = "".join(f'<script src="{r}"></script>' for r in refs)
    assert ex._script_srcs(body, base) == [base + "/app.js"]
    assert ex.scan_client_code(base, body)[2] == 1
    assert "/app.js" in seen and not outside


def test_bad_links_do_not_discard_other_findings(web_server):
    body = b'<a href="http://[">broken</a><a href="/valid/page.php">ok</a>'
    base, seen = web_server({"/": (200, {}, body), "/.env": (200, {}, b"DB_PASSWORD=sample")})
    assert any(".env" in f["title"] for f in ex.check(base))
    assert "/valid/" in seen and "/valid/page.php" in seen


def test_directory_and_script_budgets():
    base = "https://example.com"
    body = "".join(f'<a href="/{i}/b"></a>' for i in range(35000))
    assert ex._dirs_from_page(body, base) == [str(i) for i in range(ex.MAX_DIRS)]
    body = "".join(f'<script src="/{i}.js"></script>' for i in range(500))
    assert ex._script_srcs(body, base) == [base + f"/{i}.js" for i in range(ex.MAX_JS)]


def test_listing_budget_and_broken_link(monkeypatch):
    def listing(url, **kwargs):
        body = '<title>Index of /</title><a href="http://[">x</a><a href="sub/">more</a>'
        body += "".join(f'<a href="{i}.txt">x</a>' * 2 for i in range(200))
        return {"status": 200, "body": body}

    monkeypatch.setattr(ex, "raw", listing)
    monkeypatch.setattr(ex, "WALK_MAX_FILES", 350)
    files, dirs, truncated = ex.walk_listing("https://example.com", ["/"])
    assert truncated and len(files) == len(set(files)) == 350 and dirs == ["/", "/sub/"]
    assert files[0] == "/0.txt"


def test_config_validation_without_overlapping_repetitions():
    lines = "operator:ABCDEFGHIJKLM\n" * 1500
    assert ex._htpasswd(lines)
    assert not ex._htpasswd(lines + "!")
    assert not ex._htpasswd("\n" * 65536)
    comments = "<?xml version='1.0'?>\n" + "<!--a-->\n" * 4000
    assert ex._web_config(comments + "<configuration>")
    assert not ex._web_config(comments + "x")
    assert not ex._web_config("<!--<configuration>")


def test_large_malformed_responses(monkeypatch):
    base = "https://example.com"
    blank = b"\n" * 65536
    monkeypatch.setattr(ex, "raw", lambda url, **kw: {
        "status": 200, "body": blank.decode(), "data": blank, "ctype": "text/plain", "headers": {}
    } if url.endswith("/.env") else None)
    for body in ("<a " * 170000, "a" * 524288, "angular " * 65500, "<script " * 65000, "eyJabcdefgh-" * 40000):
        monkeypatch.setattr(ex, "fetch", lambda url: {"body": body})
        assert ex.check(base) == []
    [lib] = ex.detect_js_libs([("/", "angular.version = {full: '1.6.1'}")])
    assert lib["version"] == "1.6.1"


def test_direct_requests_keep_scanned_ip_across_redirects(web_server, monkeypatch, transport):
    import socket

    base, seen = web_server({
        "/": (302, {"Location": "/ok"}, b""),
        "/ok": (200, {}, b"<title>Apache Tomcat</title>Apache Tomcat"),
    }, transport)
    monkeypatch.setenv("no_proxy", "app.example.com")
    getaddrinfo = socket.getaddrinfo
    addresses = []

    def local_only(host, *args, **kwargs):
        addresses.append(host)
        assert host == "127.0.0.1"
        return getaddrinfo(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", local_only)
    url = base.replace("127.0.0.1", "app.example.com")
    hosts = {"one": {"ip": "127.0.0.1", "ports": []}}
    result = fp.fingerprint_hosts(hosts, lambda h: [(80, [url])])
    assert result["one"][0]["rule"] == "tomcat"
    assert seen[:2] == ["/", "/ok"]
    assert addresses and set(addresses) == {"127.0.0.1"}


def test_masked_http_responses_stay_private_through_server_report(web_server, tmp_path, monkeypatch):
    """Synthetic HTTP and nmap inputs, real history and bilingual CLI report files."""
    import os
    from pathlib import Path
    import stat
    import subprocess
    import sys

    import netaudit_core as core
    import netaudit_server as server

    private = b"KEY_MATERIAL_ABC123"
    token = b"t7zTEST_PREFIX_X9" * 10
    main = (b'<title>Index of /</title><a href="/example.pem">cert</a>'
            b'<script src="/app.js?token=query_VALUE_12"></script>')
    base, seen = web_server({
        "/": (200, {"Content-Type": "text/html; charset=idna"}, main),
        "/app.js?token=query_VALUE_12": (200, {}, b'api_key = "' + token + b'";'),
        "/example.pem": (200, {}, b"-----BEGIN PRIVATE KEY-----\n" + (private + b"\n") * 20
                         + b"-----END PRIVATE KEY-----"),
        "/.env": (200, {}, b"DB_USER=app\nDB_PASSWORD=pw;tail_VALUE_23\nAPP_KEY=config_VALUE_34\n"),
        "/.git/config": (200, {}, b"[core]\n[remote]\nurl = https://test:git_VALUE_45@example.com/"),
        "/web.config": (200, {}, b'<configuration><appSettings><add key="Token" value="xml_VALUE_56" />'
                        b'</appSettings></configuration>'),
    })
    ip, port = "127.0.0.1", int(base.rsplit(":", 1)[1])
    data = tmp_path / "netaudit"
    for key, name in (("DATA_DIR", ""), ("SCAN_DIR", "scans"), ("RAW_DIR", "raw")):
        monkeypatch.setattr(core, key, str(data / name))
    xml = tmp_path / "fixture.xml"
    xml.write_text(f'<nmaprun><host><status state="up"/><address addr="{ip}" addrtype="ipv4"/>'
                   f'<ports><port protocol="tcp" portid="{port}"><state state="open"/>'
                   '<service name="http"/></port></ports></host></nmaprun>')
    monkeypatch.setattr(core.ScanJob, "build_phases", lambda self: [("local", [], str(xml))])
    monkeypatch.setattr(core.ScanJob, "_exec", lambda *args: 0)
    monkeypatch.setattr(core.cdb, "info", lambda: None)
    params = dict(server.BASE_PARAMS, name="Test", targets=[ip], cve_source="none")
    result = {}
    job = core.ScanJob(params, False, lambda *_: None, lambda *_: None,
                       lambda scan, err: result.update(scan=scan, err=err))
    old = os.umask(0o022)
    try:
        job.run()
        assert result["err"] is None
        cmd = [sys.executable, server.__file__, "--config", str(data / "none.json"), "--data", str(data),
               "--lang", "en,pl", "report", job.id]
        subprocess.run(cmd, check=True, capture_output=True, timeout=30)
    finally:
        os.umask(old)
    assert {"/example.pem", "/.env", "/.git/config", "/web.config", "/app.js?token=query_VALUE_12"} <= set(seen)
    findings = result["scan"]["findings"]
    assert any("Klucz lub token" in f["title"] for f in findings)
    evidence = [e for f in findings for e in f.get("evidence", [])]
    for path in ("/.env", "/example.pem", "/web.config", "/.git/config"):
        assert any(e["url"] == base + path and ex.MASK in e["snippet"] for e in evidence)
    report = (data / "reports" / "Test" / "latest").resolve(strict=True)
    html = list(report.glob("*.html"))
    assert len(html) == 2
    for folder in [data, data / "raw", data / "scans", data / "reports", report.parent, report]:
        assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    for path in [*html, data / "scans" / (job.id + ".json"), report / "scan.json",
                 report / "changes.txt", Path(job.raw) / "scan.log"]:
        content = path.read_bytes()
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert private not in content and token[:12] not in content and b"_VALUE_" not in content

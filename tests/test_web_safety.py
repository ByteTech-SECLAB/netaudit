"""Only loopback servers and in-memory responses."""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import netaudit_exposure as ex
import netaudit_fingerprint as fp


@pytest.fixture
def web_server(monkeypatch):
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    servers = []

    def start(routes):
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
        servers.append(srv)
        threading.Thread(target=srv.serve_forever, args=(.02,), daemon=True).start()
        return f"http://127.0.0.1:{srv.server_port}", seen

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
def test_elapsed_timeout_covers_whole_response(fetch, phase, web_server):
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

    base, _ = web_server({"/": slow})
    start = time.monotonic()
    assert fetch(base, timeout=.2) is None
    assert time.monotonic() - start < 1


@pytest.mark.parametrize("module", ["fingerprint", "exposure"])
def test_cancel_before_first_response(web_server, module):
    import time
    arrived = threading.Event()
    release = threading.Event()

    def hold(handler):
        arrived.set()
        release.wait(3)

    base, seen = web_server({"/": hold})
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

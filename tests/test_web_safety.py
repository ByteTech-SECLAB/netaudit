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

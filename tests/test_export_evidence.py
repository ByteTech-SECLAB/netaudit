"""Verify the transport and storage boundaries for downloaded exports."""
import socket

import pytest

import netaudit_exposure as exposure
import netaudit_net as net


@pytest.mark.parametrize("filename,ctype", [
    ("records.csv", "application/octet-stream"),
    ("export", "text/csv; charset=utf-8"),
    ("records%2etsv", "text/plain"),
    ("export", "text/tab-separated-values"),
    ("records.SQL", "text/plain"),
    ("export", "application/sql"),
    ("key.gpg", "application/octet-stream"),
    ("export", "application/pgp-keys"),
    ("key.pgp", "application/octet-stream"),
])
def test_export_evidence_keeps_metadata_without_copying_rows(filename, ctype):
    body = "demo,example-value"
    url = f"https://example.com/{filename}?key=example-value"
    response = dict(status=200, ctype=ctype, body=body, data=body.encode())
    ev = exposure.evidence(url, response)
    assert "example-value" not in str(ev)
    assert ev["size"] == len(body) and ev["status"] == 200
    assert ev["url"] == url.split("?")[0]
    assert exposure.evidence(url, response, mask=False)["snippet"] == body


def test_unavailable_pinned_route_never_creates_evidence(monkeypatch):
    monkeypatch.setenv("http_proxy", "http://proxy.example.com:8080")
    monkeypatch.setenv("no_proxy", "")
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: pytest.fail("unexpected connection"))
    token = net.web_ip.set("192.0.2.1")
    try:
        assert exposure.check("http://example.com") == []
    finally:
        net.web_ip.reset(token)

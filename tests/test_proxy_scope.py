"""Use a fake connection factory to assert no out-of-scope connection is attempted."""
import socket

import pytest

import netaudit_exposure as exposure
import netaudit_fingerprint as fingerprint
import netaudit_net as net


@pytest.mark.parametrize("scheme", ["http", "https"])
@pytest.mark.parametrize("fetch", [fingerprint.fetch, exposure.raw])
def test_pinned_request_declines_proxy_transport(monkeypatch, scheme, fetch):
    attempts = []

    def offline(address, *args, **kwargs):
        attempts.append(address)
        raise OSError("offline")

    monkeypatch.setattr(socket, "create_connection", offline)
    monkeypatch.setenv(scheme + "_proxy", "http://proxy.example.com:8000")
    monkeypatch.setenv("no_proxy", "")
    monkeypatch.delenv("NO_PROXY", raising=False)
    token = net.web_ip.set("192.0.2.1")
    try:
        assert fetch(scheme + "://example.com/") is None
        assert attempts == []
    finally:
        net.web_ip.reset(token)

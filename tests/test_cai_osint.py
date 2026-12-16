"""Unit tests for cai-osint scope guard and host normalization."""
import json
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from server import audit_ports_services, clean_host, is_target_authorized


def test_clean_host_normalization():
    assert clean_host("https://Example.com:8443/path") == "example.com"
    assert clean_host("http://sub.domain.org/") == "sub.domain.org"


def test_scope_guard_blocks_unlisted_external_targets():
    os.environ.pop("CAI_AUTHORIZED_TARGETS", None)
    ok, _ = is_target_authorized("example.com", authorized=False)
    assert ok is False
    payload = json.loads(audit_ports_services("https://example.com"))
    assert payload["error"] == "SCOPE_DENIED"


def test_scope_guard_allows_loopback_and_allowlist(monkeypatch):
    ok_local, reason = is_target_authorized("127.0.0.1")
    assert ok_local is True
    assert reason == "local-loopback"

    monkeypatch.setenv("CAI_AUTHORIZED_TARGETS", "internal.corp")
    ok_sub, reason_sub = is_target_authorized("api.internal.corp")
    assert ok_sub is True
    assert reason_sub == "env-allowlist"


def test_probe_services_unknown_port_fallback(monkeypatch):
    from unittest.mock import MagicMock

    from app.recon import OSINTReconEngine

    fake_sock = MagicMock()
    fake_sock.connect_ex.return_value = 0
    fake_sock.recv.return_value = b""

    monkeypatch.setattr("app.recon.socket.socket", lambda *a, **kw: fake_sock)
    monkeypatch.setattr(
        "app.recon.socket.getservbyport",
        lambda _port: (_ for _ in ()).throw(OSError("port/proto not found")),
    )

    engine = OSINTReconEngine(timeout=0.5)
    services = engine.probe_services("127.0.0.1", ports=[999])
    assert len(services) == 1
    assert services[0]["port"] == 999
    assert services[0]["service"] == "unknown"


def test_report_low_badge_and_flat_output_path(tmp_path, monkeypatch):
    from app.report import generate_markdown_report

    monkeypatch.chdir(tmp_path)
    data = {
        "target": "127.0.0.1",
        "security_score": 9.3,
        "posture": "SECURE",
        "scan_timestamp": "2026-01-01T00:00:00Z",
        "findings": [
            {
                "severity": "LOW",
                "title": "Weak HTTP Security Header Coverage",
                "desc": "Only 2/7 headers present.",
                "remediation": "Add recommended headers.",
            }
        ],
        "open_services": [],
    }
    md = generate_markdown_report(data, output_path="flat_report.md")
    assert "🟢 LOW" in md
    assert (tmp_path / "flat_report.md").exists()

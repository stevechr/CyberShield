"""Tests for URL target extraction, CMS/hosting/site-info detection, VA tiers, 24/7 monitor, and security headers."""
from fastapi.testclient import TestClient
import pytest
from app.main import app
from app.scanner import UnsafeTarget, detect_cms, detect_hosting, extract_hostname_from_target, extract_site_info


def test_extract_hostname_from_target():
    assert extract_hostname_from_target("https://Example.COM/login?next=/") == "example.com"
    assert extract_hostname_from_target("http://sub.example.com:8443") == "sub.example.com"
    for bad in ("ftp://example.com", "https://user:pass@example.com", "https://127.0.0.1", "http://localhost"):
        with pytest.raises(UnsafeTarget):
            extract_hostname_from_target(bad)


def test_detect_cms_hosting_and_site_info():
    cms = detect_cms({"server": "nginx", "cf-ray": "abc"}, '<link href="/wp-content/themes/x.css"><script src="/wp-includes/a.js"></script>')
    assert cms["name"] == "WordPress"
    assert cms["confidence"] == "high"
    assert "Cloudflare" in cms["technologies"]

    hosting = detect_hosting("1.1.1.1", {"cf-ray": "123"})
    assert hosting["provider"] == "Cloudflare"

    long_desc = "Explore the official website for news, operations, careers, events, history, and continuous updates on national programs and services."
    info = extract_site_info(f'<title>Official Site</title><meta name="description" content="{long_desc}">')
    assert info["title"] == "Official Site"
    assert len(info["description"]) <= 110
    assert info["description"].endswith("…")


def test_security_headers_include_csp():
    with TestClient(app, base_url="http://localhost") as client:
        r = client.get("/api/billing/plans")
        assert r.status_code == 200
        assert "Content-Security-Policy" in r.headers
        assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]
        slugs = [p["slug"] for p in r.json()]
        assert slugs == ["basic-scan", "standard-scan", "advanced-scan"]


def test_free_scan_and_pay_scan_validation_and_ordering(monkeypatch):
    import app.free_scan_api as fsa
    with TestClient(app, base_url="http://localhost") as client:
        # Consent required
        r = client.post("/api/free-scan", json={"hostname": "https://example.com", "confirmed_authorised": False})
        assert r.status_code == 400

        # Mock run_safe_assessment to return unsorted findings
        fake_result = {
            "hostname": "example.com",
            "primary_ip": "93.184.216.34",
            "resolved_addresses": ["93.184.216.34"],
            "cms": {"name": "Not detected", "confidence": "none", "evidence": [], "server": "nginx", "technologies": ["Nginx"]},
            "site_info": {"title": "Example", "description": "Short description"},
            "hosting": {"provider": "Cloudflare", "ptr": None, "source": "http_headers"},
            "tls_expires_at": "2027-01-01 00:00 UTC",
            "checks": [{"type": "https_head", "status": "passed", "evidence": {"status_code": 200, "tls": True, "tls_days_left": 30}}],
            "findings": [
                {"title": "Info item", "severity": "info", "description": "d", "recommendation": "r"},
                {"title": "Critical item", "severity": "critical", "description": "d", "recommendation": "r"},
                {"title": "Medium item", "severity": "medium", "description": "d", "recommendation": "r"},
                {"title": "High item", "severity": "high", "description": "d", "recommendation": "r"},
                {"title": "Low item", "severity": "low", "description": "d", "recommendation": "r"},
            ],
            "completed_at": "2026-11-27T00:00:00+00:00",
        }
        monkeypatch.setattr(fsa, "run_safe_assessment", lambda host: dict(fake_result))
        monkeypatch.setattr(fsa, "run_deep_va", lambda host, tier, res: res)

        r_free = client.post("/api/free-scan", json={"hostname": "https://example.com", "confirmed_authorised": True})
        assert r_free.status_code == 200
        sevs = [f["severity"] for f in r_free.json()["result"]["findings"]]
        assert sevs == ["critical", "high", "medium", "low", "info"]

        r_pay = client.post("/api/pay-scan", json={
            "tier": "standard-scan",
            "hostname": "https://example.com",
            "email": "test@example.com",
            "confirmed_authorised": True,
        })
        assert r_pay.status_code == 200
        assert r_pay.json()["tier"] == "standard-scan"
        assert r_pay.json()["amount_minor"] == 2999


def test_monitor_247_plans_and_defacement_lifecycle(monkeypatch):
    import app.monitor_247_api as mon
    with TestClient(app, base_url="http://localhost") as client:
        plans = client.get("/api/monitor-247/plans").json()
        assert [p["slug"] for p in plans] == ["monitor-1m", "monitor-6m", "monitor-1y"]
        assert [p["amount_minor"] for p in plans] == [1900, 9900, 17900]

        monkeypatch.setattr(mon, "resolve_public", lambda host: ["93.184.216.34"])
        snapshots = [
            {"reachable": True, "status_code": 200, "latency_ms": 40, "body_hash": "hash1", "title": "Home", "defacement_hits": [], "error": None},
            {"reachable": True, "status_code": 200, "latency_ms": 45, "body_hash": "hash2", "title": "Hacked by TeamX", "defacement_hits": ["hacked by"], "error": None},
        ]
        monkeypatch.setattr(mon, "_fetch_site_snapshot", lambda host: snapshots.pop(0))

        c = client.post("/api/monitor-247", json={
            "url": "https://example.com",
            "email": "alerts@example.com",
            "plan_slug": "monitor-6m",
            "confirmed_authorised": True,
        })
        assert c.status_code == 201
        mid = c.json()["id"]
        assert c.json()["initial_check"]["status"] == "up"
        assert c.json()["plan_name"] == "6 Months"

        chk = client.post(f"/api/monitor-247/{mid}/check")
        assert chk.status_code == 200
        assert chk.json()["status"] == "defaced"
        assert chk.json()["email_alert_triggered"] is True

        evs = client.get(f"/api/monitor-247/{mid}/events").json()
        assert len(evs) == 2

        d = client.delete(f"/api/monitor-247/{mid}")
        assert d.status_code == 200


def test_url_spam_checker_and_file_malware_scanner(monkeypatch):
    import app.tools_api as tools
    with TestClient(app, base_url="http://localhost") as client:
        # Phishing / spam URL signals
        r_bad = client.post("/api/tools/url-check", json={"url": "http://192.168.1.50/paypal/login/verify"})
        assert r_bad.status_code == 200
        assert r_bad.json()["verdict"] == "spam_or_phishing"
        assert r_bad.json()["risk_score"] >= 55

        # Legitimate URL with mocked DNS & TLS
        monkeypatch.setattr(tools, "resolve_public", lambda h: ["93.184.216.34"])
        r_ok = client.post("/api/tools/url-check", json={"url": "https://example.com"})
        assert r_ok.status_code == 200
        assert r_ok.json()["hostname"] == "example.com"

        # Clean text file upload
        r_clean = client.post("/api/tools/file-scan", files={"file": ("notes.txt", b"Hello secure world", "text/plain")})
        assert r_clean.status_code == 200
        assert r_clean.json()["verdict"] == "clean"

        # EICAR test virus + disguised executable
        eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
        r_eicar = client.post("/api/tools/file-scan", files={"file": ("eicar.txt", eicar, "text/plain")})
        assert r_eicar.status_code == 200
        assert r_eicar.json()["verdict"] == "malicious"

        r_spoof = client.post("/api/tools/file-scan", files={"file": ("invoice.pdf.exe", b"MZ\x90\x00test", "application/octet-stream")})
        assert r_spoof.status_code == 200
        assert r_spoof.json()["verdict"] == "malicious"

        r_eml = client.post("/api/tools/email-security", json={"domain": "example.com"})
        assert r_eml.status_code == 200
        assert "spf" in r_eml.json() and "dmarc" in r_eml.json()


def test_desktop_downloads_licensing_transfer_and_zip_audit(tmp_path):
    import io, sys, zipfile
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "desktop"))
    import shield_va_desktop as desk

    with TestClient(app, base_url="http://localhost") as client:
        # Version endpoint for Check for Updates
        ver = client.get("/api/desktop/version")
        assert ver.status_code == 200
        vdata = ver.json()
        assert vdata["version"] == "3.2.0"
        assert vdata["build_sha256"]
        assert vdata["script_sha256"]

        dl_script = client.get("/api/desktop/download/script")
        assert dl_script.status_code == 200
        assert b"APP_VERSION" in dl_script.content

        # OS downloads (windows .exe, macos .zip, linux .zip)
        dl_win = client.get("/api/desktop/download/windows")
        assert dl_win.status_code == 200
        assert dl_win.content[:2] == b"MZ"

        for plat, expected_ext in [
            ("macos", ".command"),
            ("linux", ".sh"),
        ]:
            dl = client.get(f"/api/desktop/download/{plat}")
            assert dl.status_code == 200
            assert expected_ext in dl.headers.get("content-disposition", "")
            assert dl.content.startswith(b"#!/usr/bin/env bash")
            assert b"Cybersoft Shield Desktop VA" in dl.content

        # Issue -> Activate on PC1 -> Reject PC2 -> Transfer to PC2
        iss = client.post("/api/desktop/licenses/issue", json={"email": "owner@example.com"})
        assert iss.status_code == 201
        lk = iss.json()["license_key"]

        act1 = client.post("/api/desktop/licenses/activate", json={"license_key": lk, "device_id": "dev-11111111", "device_name": "PC-One"})
        assert act1.status_code == 200
        assert act1.json()["certificate"]["device_id"] == "dev-11111111"

        act2 = client.post("/api/desktop/licenses/activate", json={"license_key": lk, "device_id": "dev-22222222", "device_name": "PC-Two"})
        assert act2.status_code == 409

        tr = client.post("/api/desktop/licenses/transfer", json={
            "license_key": lk, "email": "owner@example.com",
            "new_device_id": "dev-22222222", "new_device_name": "PC-Two",
        })
        assert tr.status_code == 200
        assert tr.json()["certificate"]["device_id"] == "dev-22222222"

    # Offline ZIP source audit + HTML report generation
    zpath = tmp_path / "src.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("app.py", 'API_KEY = "supersecretvalue123"\nos.system("ls")\n')
        zf.writestr(".env", "DB_PASS=1234\n")
    rep = desk.scan_zip_or_folder(str(zpath))
    assert rep["files_scanned"] == 2
    assert len(rep["findings"]) >= 3
    html_out = desk.render_html_report(rep)
    assert "Vulnerability Assessment Report" in html_out
    pdf_out = desk.render_pdf_report(rep)
    assert pdf_out.startswith(b"%PDF-1.4")
    assert b"%%EOF" in pdf_out[-32:]
    assert b"Cybersoft Shield" in pdf_out


def test_desktop_scan_host_custom_port_and_headers():
    import sys
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from pathlib import Path

    desktop_dir = Path(__file__).resolve().parents[2] / "desktop"
    if str(desktop_dir) not in sys.path:
        sys.path.insert(0, str(desktop_dir))
    import shield_va_desktop as desk

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, format, *args):
            return

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        free_rep = desk.scan_host(f"http://127.0.0.1:{port}", advanced=False)
        free_titles = [f["title"] for f in free_rep["findings"]]
        assert "Content Security Policy missing" in free_titles
        assert "Permissions-Policy missing" in free_titles
        assert not any("Wildcard CORS" in x for x in free_titles)
        assert free_rep["open_ports"] == []

        rep = desk.scan_host(f"http://127.0.0.1:{port}", advanced=True)
        titles = [f["title"] for f in rep["findings"]]
        assert rep["target"] == f"127.0.0.1:{port}"
        assert any("Unencrypted HTTP" in x for x in titles)
        assert "Content Security Policy missing" in titles
        assert "Permissions-Policy missing" in titles
        assert any("Wildcard CORS" in x for x in titles)
        assert any(p["port"] == port for p in rep["open_ports"])

        dt = desk.parse_schedule_datetime("2026-11-28", "14:30")
        assert dt.year == 2026 and dt.hour == 14 and dt.minute == 30
        assert desk.compute_next_run(dt, "once") is None
        assert desk.compute_next_run(dt, "daily", now=dt).day == 29
        assert desk.compute_next_run(dt, "weekly", now=dt).day == 5

        srep = desk.execute_scheduled_scan({"id": "T1", "target": f"http://127.0.0.1:{port}", "scan_type": "basic"}, save_report=False)
        assert srep["mode"] == "free_basic"
        assert len(srep["findings"]) >= 5
        assert 0 <= srep["trurisk_score"] <= 1000
        assert all(f.get("qid", "").startswith("QID-") and "cvss" in f for f in srep["findings"])
        csv_out = desk.render_csv_report(srep)
        assert "QID,Severity,CVSS,Category,Title" in csv_out
        comp = desk.scan_local_compliance()
        assert comp["mode"] == "policy_compliance_audit"
        assert "trurisk_score" in comp
    finally:
        srv.shutdown()
        srv.server_close()


def test_admin_2fa_login_and_business_controls():
    import pyotp
    from cryptography.fernet import Fernet
    from app.config import settings

    orig_admins = settings.admin_emails
    orig_mfa_key = settings.mfa_encryption_key
    settings.admin_emails = "boss@cybersoftshield.com"
    settings.mfa_encryption_key = Fernet.generate_key().decode()
    try:
        with TestClient(app, base_url="http://localhost") as client:
            reg = client.post("/api/auth/register", json={
                "email": "boss@cybersoftshield.com",
                "password": "AdminStrongPassword!99",
                "org_name": "Cybersoft HQ",
            })
            assert reg.status_code == 201
            tok = reg.json()["development_verification_token"]
            assert client.get(f"/api/auth/verify-email?token={tok}").status_code == 200

            login1 = client.post("/api/auth/login", json={
                "email": "boss@cybersoftshield.com",
                "password": "AdminStrongPassword!99",
            })
            assert login1.status_code == 200 and login1.json()["mfa_required"] is False

            csrf = client.cookies.get("cs_csrf", "")
            setup = client.post("/api/auth/mfa/setup", headers={"X-CSRF-Token": csrf})
            assert setup.status_code == 200
            secret = setup.json()["secret"]
            code = pyotp.TOTP(secret).now()
            en = client.post("/api/auth/mfa/enable", json={"code": code}, headers={"X-CSRF-Token": csrf})
            assert en.status_code == 200 and en.json()["mfa_enabled"] is True

            client.cookies.clear()
            login2 = client.post("/api/auth/login", json={
                "email": "boss@cybersoftshield.com",
                "password": "AdminStrongPassword!99",
            })
            assert login2.status_code == 200 and login2.json()["mfa_required"] is True

            ver = client.post("/api/auth/mfa/verify", json={"code": pyotp.TOTP(secret).now()}, headers={"X-CSRF-Token": client.cookies.get("cs_csrf", "")})
            assert ver.status_code == 200 and ver.json()["mfa_verified"] is True

            for ep in ("/api/admin/me", "/api/admin/overview", "/api/admin/analytics", "/api/admin/monitors", "/api/admin/desktop-licenses", "/api/admin/free-scans", "/api/admin/audit"):
                r = client.get(ep)
                assert r.status_code == 200, f"{ep} failed: {r.text}"
            assert client.get("/api/admin/me").json()["mfa_enabled"] is True
    finally:
        settings.admin_emails = orig_admins
        settings.mfa_encryption_key = orig_mfa_key

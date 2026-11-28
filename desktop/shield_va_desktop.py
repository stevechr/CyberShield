#!/usr/bin/env python3
"""
Cybersoft Shield Desktop VA Tool (Windows / macOS / Linux)
Works 100% offline once installed. Zero third-party dependencies required.
"""
import hashlib
import html
import ipaddress
import json
import os
import pathlib
import platform
import re
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

APP_VERSION = "3.2.0"
DEFAULT_SERVER_URL = os.environ.get("CS_SHIELD_URL", "http://127.0.0.1:3000")
CONFIG_DIR = pathlib.Path.home() / ".cybersoft-shield"
LICENSE_FILE = CONFIG_DIR / "license.json"
SCHEDULES_FILE = CONFIG_DIR / "schedules.json"
ASSETS_FILE = CONFIG_DIR / "assets.json"
REPORTS_DIR = CONFIG_DIR / "reports"

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
CVSS_BY_SEV = {"critical": 9.8, "high": 7.5, "medium": 5.3, "low": 3.1, "info": 0.0}

COMMON_PORTS = [
    (21, "FTP"), (22, "SSH"), (23, "Telnet"), (25, "SMTP"), (53, "DNS"),
    (80, "HTTP"), (110, "POP3"), (135, "MSRPC"), (139, "NetBIOS"), (143, "IMAP"),
    (443, "HTTPS"), (445, "SMB"), (1433, "MSSQL"), (3306, "MySQL"), (3389, "RDP"),
    (5432, "PostgreSQL"), (6379, "Redis"), (8080, "HTTP-Alt"), (8443, "HTTPS-Alt"), (27017, "MongoDB"),
]
RISKY_PORTS = {21, 23, 135, 139, 445, 1433, 3306, 3389, 5432, 6379, 27017}

SOURCE_EXTS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".php", ".rb", ".java", ".cs", ".go",
    ".env", ".yml", ".yaml", ".json", ".xml", ".conf", ".ini", ".sh", ".bat", ".ps1", ".sql", ".html",
}

CODE_RULES = [
    ("critical", "Hardcoded AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}"), "Move AWS credentials to IAM roles or environment variables and rotate the key."),
    ("critical", "Private Key Material in Source", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), "Remove private keys from source repositories and store them in a secrets manager."),
    ("high", "Hardcoded Secret / Password Assignment", re.compile(r"""(?:password|passwd|api_key|apikey|secret_key|jwt_secret)\s*=\s*["'][^"']{6,}["']""", re.I), "Load secrets from environment variables or a vault instead of hardcoding them."),
    ("high", "OS Command Injection Sink (shell=True / os.system)", re.compile(r"""(?:subprocess\.\w+\([^)]*shell\s*=\s*True|os\.system\s*\()"""), "Pass argument lists with shell=False and avoid os.system()."),
    ("high", "Unsafe Dynamic Code Execution (eval / exec / pickle)", re.compile(r"""\b(?:eval|exec|pickle\.loads)\s*\("""), "Avoid eval/exec/pickle on untrusted data; use ast.literal_eval or JSON."),
    ("medium", "TLS Verification Disabled (verify=False)", re.compile(r"""verify\s*=\s*False|ssl\._create_unverified_context"""), "Enable strict TLS certificate verification."),
    ("medium", "Potential XSS Sink (innerHTML)", re.compile(r"""\.innerHTML\s*="""), "Escape untrusted values or use textContent instead of raw innerHTML."),
    ("low", "Debug Mode Enabled (DEBUG = True)", re.compile(r"""\bDEBUG\s*=\s*True\b"""), "Ensure DEBUG is disabled in production builds."),
]


def get_device_id() -> str:
    raw = f"{platform.system()}|{platform.node()}|{platform.machine()}|{uuid.getnode()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def get_device_name() -> str:
    return f"{platform.node() or 'workstation'} ({platform.system()})"


def load_local_license() -> dict | None:
    if not LICENSE_FILE.exists():
        return None
    try:
        cert = json.loads(LICENSE_FILE.read_text(encoding="utf-8"))
        if cert.get("device_id") == get_device_id() and cert.get("license_key") and cert.get("signature"):
            return cert
    except Exception:
        pass
    return None


def save_local_license(cert: dict) -> None:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    LICENSE_FILE.write_text(json.dumps(cert, indent=2), encoding="utf-8")


def clear_local_license() -> None:
    if LICENSE_FILE.exists():
        LICENSE_FILE.unlink()


def load_schedules() -> list[dict]:
    if not SCHEDULES_FILE.exists():
        return []
    try:
        data = json.loads(SCHEDULES_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception:
        return []


def save_schedules(rows: list[dict]) -> None:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    SCHEDULES_FILE.write_text(json.dumps(rows, indent=2), encoding="utf-8")


def parse_schedule_datetime(date_str: str, time_str: str) -> datetime:
    d_str = (date_str or "").strip()
    t_str = (time_str or "").strip()
    try:
        return datetime.strptime(f"{d_str} {t_str}", "%Y-%m-%d %H:%M")
    except ValueError as exc:
        raise ValueError("Enter Date as YYYY-MM-DD and Time as HH:MM (24-hour).") from exc


def compute_next_run(run_dt: datetime, repeat: str, now: datetime | None = None) -> datetime | None:
    rep = (repeat or "once").lower()
    if rep == "once":
        return None
    ref = now or datetime.now()
    step = timedelta(days=1 if rep == "daily" else 7)
    nxt = run_dt + step
    while nxt <= ref:
        nxt += step
    return nxt


def execute_scheduled_scan(item: dict, save_report: bool = True) -> dict:
    scan_type = item.get("scan_type", "basic")
    target = item.get("target", "")
    if scan_type in ("advanced", "zip") and not load_local_license():
        raise RuntimeError("Advanced / ZIP scheduled scans require an activated license key.")
    if scan_type == "zip":
        rep = scan_zip_or_folder(target)
    else:
        rep = scan_host(target, advanced=(scan_type == "advanced"))
    if save_report:
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        out_file = REPORTS_DIR / f"scheduled-{item.get('id', 'job')}-{stamp}.html"
        out_file.write_text(render_html_report(rep), encoding="utf-8")
        rep["saved_report_path"] = str(out_file)
    return rep


def _sort_findings(findings: list[dict]) -> list[dict]:
    enriched = []
    for f in findings:
        item = dict(f)
        sev = (item.get("severity") or "info").lower()
        t_low = (item.get("title") or "").lower()
        if "qid" not in item:
            if "tls" in t_low or "ssl" in t_low or "unencrypted http" in t_low:
                item["qid"] = "QID-38173"
                item.setdefault("category", "TLS / Crypto")
            elif "port" in t_low or "subnet" in t_low or "host" in t_low:
                item["qid"] = "QID-86420"
                item.setdefault("category", "Network (VMDR)")
            elif ".env" in t_low or ".git" in t_low or "phpinfo" in t_low or "actuator" in t_low or "swagger" in t_low or "method" in t_low or "cors" in t_low:
                item["qid"] = "QID-150021"
                item.setdefault("category", "Web App (WAS)")
            elif "firewall" in t_low or "compliance" in t_low or "posture" in t_low:
                item["qid"] = "QID-45401"
                item.setdefault("category", "Compliance (PC)")
            elif "missing" in t_low or "redirect" in t_low or "cookie" in t_low or "banner" in t_low:
                item["qid"] = "QID-11827"
                item.setdefault("category", "Web App (WAS)")
            else:
                item["qid"] = "QID-71001"
                item.setdefault("category", "Source SAST")
        item.setdefault("cvss", CVSS_BY_SEV.get(sev, 0.0))
        enriched.append(item)
    return sorted(enriched, key=lambda f: SEV_ORDER.get(f.get("severity", "info"), 99))


def compute_trurisk_score(findings: list[dict]) -> int:
    """Compute a Qualys-style 0-1000 TruRisk score from finding severities."""
    weights = {"critical": 260, "high": 140, "medium": 65, "low": 25, "info": 5}
    raw = sum(weights.get((f.get("severity") or "info").lower(), 5) for f in findings)
    return min(1000, raw)


def _parse_target(raw: str) -> tuple[str | None, str, int | None, str]:
    val = (raw or "").strip()
    if not val:
        raise ValueError("Enter a hostname, IP address, or http(s) URL.")
    if "://" in val:
        p = urlparse(val)
        if not p.hostname:
            raise ValueError("Invalid URL.")
        return (p.scheme.lower(), p.hostname.lower().rstrip("."), p.port, p.path or "/")
    host_part, _, path_part = val.partition("/")
    base_path = "/" + path_part if path_part else "/"
    if ":" in host_part and not host_part.startswith("["):
        h, _, port_str = host_part.rpartition(":")
        if port_str.isdigit():
            return (None, h.lower().rstrip("."), int(port_str), base_path)
    return (None, host_part.strip("[]").lower().rstrip("."), None, base_path)


def _http_probe(host: str, ip: str, port: int, path: str = "/", method: str = "GET", use_tls: bool | None = None) -> dict:
    started = time.monotonic()
    if use_tls is None:
        use_tls = port in (443, 8443)
    raw = socket.create_connection((ip, port), timeout=4)
    try:
        raw.settimeout(6)
        sock = raw
        cert_info = {}
        if use_tls:
            try:
                ctx = ssl.create_default_context()
                sock = ctx.wrap_socket(raw, server_hostname=host)
                cert_info["tls_verified"] = True
            except ssl.SSLCertVerificationError as exc:
                raw.close()
                raw = socket.create_connection((ip, port), timeout=4)
                raw.settimeout(6)
                ctx = ssl._create_unverified_context()
                sock = ctx.wrap_socket(raw, server_hostname=host)
                cert_info["tls_verified"] = False
                cert_info["tls_error"] = type(exc).__name__
            cert = sock.getpeercert() or {}
            exp = cert.get("notAfter")
            if exp:
                ts = ssl.cert_time_to_seconds(exp)
                cert_info["tls_days_left"] = int((ts - datetime.now(timezone.utc).timestamp()) / 86400)
                cert_info["tls_expires_at"] = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            cipher = sock.cipher()
            cert_info["tls_protocol"] = sock.version()
            cert_info["tls_cipher"] = cipher[0] if cipher else None

        host_hdr = host if port in (80, 443) else f"{host}:{port}"
        req = f"{method} {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: CybersoftShield-DesktopVA/{APP_VERSION}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n".encode("ascii")
        sock.sendall(req)
        data = b""
        while len(data) < 32768:
            chunk = sock.recv(min(4096, 32768 - len(data)))
            if not chunk:
                break
            data += chunk
        head, _, body = data.partition(b"\r\n\r\n")
        lines = head.decode("iso-8859-1", "replace").split("\r\n")
        code = int(lines[0].split()[1]) if lines and len(lines[0].split()) > 1 and lines[0].split()[1].isdigit() else None
        headers = {}
        set_cookies = []
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                lk = k.strip().lower()
                val = v.strip()
                if lk == "set-cookie":
                    set_cookies.append(val)
                headers[lk] = val
        return {
            "port": port, "use_tls": use_tls, "status_code": code, "headers": headers, "set_cookies": set_cookies,
            "body": body.decode("utf-8", "replace"), "latency_ms": int((time.monotonic() - started) * 1000),
            **cert_info,
        }
    finally:
        try:
            raw.close()
        except Exception:
            pass


def scan_host(target: str, advanced: bool = False, profile: str | None = None) -> dict:
    """Scan a web host, LAN IP, or CIDR subnet (supports Free Basic, WAS, VMDR, Full)."""
    raw_t = (target or "").strip()
    prof = (profile or ("advanced" if advanced else "basic")).lower()
    is_adv = advanced or prof in ("advanced", "was", "vmdr", "full")

    if "/" in raw_t and "://" not in raw_t:
        try:
            ipaddress.ip_network(raw_t, strict=False)
            return scan_cidr_subnet(raw_t)
        except ValueError:
            pass

    scheme, host, explicit_port, base_path = _parse_target(target)
    try:
        ipaddress.ip_address(host)
        ips = [host]
    except ValueError:
        rows = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        raw_ips = sorted({r[4][0] for r in rows})
        ips = [a for a in raw_ips if ":" not in a] + [a for a in raw_ips if ":" in a]
    if not ips:
        raise RuntimeError(f"Could not resolve {host}")
    ip = ips[0]

    findings: list[dict] = []
    checks: list[dict] = []
    https_res = http_res = None

    if explicit_port is not None:
        use_tls = (scheme == "https") or (scheme is None and explicit_port in (443, 8443))
        targets_to_probe = [(explicit_port, "https" if use_tls else "http", use_tls)]
    elif scheme == "http":
        targets_to_probe = [(80, "http", False), (443, "https", True)]
    else:
        targets_to_probe = [(443, "https", True), (80, "http", False)]

    for port, label, use_tls in targets_to_probe:
        try:
            res = _http_probe(host, ip, port, path=base_path, use_tls=use_tls)
            checks.append({"check": f"{label}_probe:{port}", "status": "passed", "detail": f"HTTP {res['status_code']} ({res['latency_ms']} ms)"})
            if use_tls:
                https_res = res
                days = res.get("tls_days_left")
                if res.get("tls_verified") is False:
                    findings.append({"severity": "high", "title": "TLS certificate validation failed", "evidence": {"error": res.get("tls_error"), "port": port}, "recommendation": "Install a valid certificate issued by a trusted CA and verify the full certificate chain."})
                if days is not None and days < 0:
                    findings.append({"severity": "critical", "title": "TLS certificate expired", "evidence": {"expires_at": res.get("tls_expires_at"), "days_expired": abs(days), "port": port}, "recommendation": "Renew the certificate and verify the complete chain."})
                elif days is not None and 0 <= days <= 14:
                    findings.append({"severity": "high", "title": "TLS certificate nearing expiry", "evidence": {"expires_at": res.get("tls_expires_at"), "days_remaining": days, "port": port}, "recommendation": "Renew the certificate and configure expiry monitoring."})
            else:
                http_res = res
        except Exception as exc:
            checks.append({"check": f"{label}_probe:{port}", "status": "failed", "detail": type(exc).__name__})

    web_res = https_res or http_res
    if http_res and https_res and http_res.get("status_code") in (200, 301, 302, 307, 308):
        loc = http_res.get("headers", {}).get("location", "")
        if not loc.lower().startswith("https://"):
            findings.append({
                "severity": "medium",
                "title": "HTTP endpoint does not clearly redirect to HTTPS",
                "evidence": {"http_status": http_res.get("status_code"), "location": loc, "port": http_res["port"]},
                "recommendation": "Redirect HTTP requests to HTTPS and ensure cookies are Secure.",
            })
    elif http_res and not https_res:
        findings.append({
            "severity": "medium",
            "title": "Unencrypted HTTP Service (TLS/HTTPS Not Enabled)",
            "evidence": {"port": http_res["port"], "status_code": http_res.get("status_code")},
            "recommendation": "Serve traffic over HTTPS with TLS 1.2/1.3 and redirect HTTP to HTTPS.",
        })

    if web_res:
        hdrs = web_res.get("headers", {})
        header_rules = [
            ("content-security-policy", "Content Security Policy missing", "low", "Define a restrictive Content-Security-Policy appropriate for the application."),
            ("x-frame-options", "X-Frame-Options missing", "low", "Set X-Frame-Options: DENY or SAMEORIGIN (or CSP frame-ancestors) to prevent clickjacking."),
            ("x-content-type-options", "X-Content-Type-Options missing", "low", "Set X-Content-Type-Options: nosniff."),
            ("permissions-policy", "Permissions-Policy missing", "info", "Define a Permissions-Policy header to restrict browser features like camera and geolocation."),
            ("referrer-policy", "Referrer-Policy missing", "info", "Set a Referrer-Policy suitable for the site's privacy requirements."),
        ]
        if https_res:
            header_rules.insert(0, ("strict-transport-security", "HTTP Strict Transport Security missing", "medium", "After confirming HTTPS is deployed correctly, configure an appropriate HSTS policy."))
        for h, title, sev, rec in header_rules:
            if h not in hdrs:
                findings.append({"severity": sev, "title": title, "evidence": {"missing_header": h, "port": web_res["port"]}, "recommendation": rec})

        if is_adv:
            for leak_hdr in ("server", "x-powered-by"):
                if leak_hdr in hdrs:
                    findings.append({
                        "severity": "info",
                        "title": f"Technology Banner Exposed ({leak_hdr.title()}: {hdrs[leak_hdr]})",
                        "evidence": {"header": leak_hdr, "value": hdrs[leak_hdr]},
                        "recommendation": f"Suppress or generalize the {leak_hdr} response header.",
                    })
            if hdrs.get("access-control-allow-origin") == "*":
                findings.append({
                    "severity": "medium",
                    "title": "Permissive Wildcard CORS (Access-Control-Allow-Origin: *)",
                    "evidence": {"header": "access-control-allow-origin", "value": "*"},
                    "recommendation": "Restrict CORS origins to trusted domains.",
                })
            for ck in web_res.get("set_cookies", []):
                low_ck = ck.lower()
                if "httponly" not in low_ck or (https_res and "secure" not in low_ck):
                    findings.append({
                        "severity": "medium",
                        "title": "Cookie Missing Security Flags (HttpOnly / Secure)",
                        "evidence": {"cookie": ck.split(";", 1)[0]},
                        "recommendation": "Set HttpOnly, Secure, and SameSite attributes on session cookies.",
                    })
                    break
            if https_res and https_res.get("tls_protocol") in ("TLSv1", "TLSv1.1", "SSLv3"):
                findings.append({
                    "severity": "high",
                    "title": f"Deprecated TLS Protocol Negotiated ({https_res.get('tls_protocol')})",
                    "evidence": {"protocol": https_res.get("tls_protocol"), "cipher": https_res.get("tls_cipher")},
                    "recommendation": "Disable TLS 1.0/1.1 and enforce TLS 1.2 or TLS 1.3.",
                })

    open_ports = []
    if is_adv:
        port_list = list(COMMON_PORTS)
        if explicit_port and all(p != explicit_port for p, _ in port_list):
            port_list.append((explicit_port, "Target-Port"))
        af = socket.AF_INET6 if ":" in ip else socket.AF_INET

        def _probe_port(item: tuple[int, str]):
            port, svc = item
            s = socket.socket(af, socket.SOCK_STREAM)
            s.settimeout(0.6)
            try:
                if s.connect_ex((ip, port)) == 0:
                    banner = ""
                    if port in (21, 22, 25, 110, 143):
                        try:
                            s.settimeout(0.5)
                            banner = s.recv(128).decode("utf-8", "replace").strip()
                        except Exception:
                            pass
                    return {"port": port, "service": svc, "banner": banner}
            except OSError:
                return None
            finally:
                s.close()
            return None

        with ThreadPoolExecutor(max_workers=20) as pool:
            for res_p in pool.map(_probe_port, port_list):
                if res_p:
                    open_ports.append(res_p)
                    if res_p["port"] in RISKY_PORTS:
                        findings.append({
                            "severity": "high",
                            "title": f"Sensitive Port {res_p['port']} ({res_p['service']}) Open",
                            "evidence": {"ip": ip, "port": res_p["port"], "banner": res_p["banner"]},
                            "recommendation": f"Restrict {res_p['service']} port {res_p['port']} via firewall rules.",
                        })

        if web_res:
            probe_port = web_res["port"]
            probe_tls = bool(web_res.get("use_tls"))
            try:
                opt_res = _http_probe(host, ip, probe_port, path=base_path, method="OPTIONS", use_tls=probe_tls)
                allow_hdr = opt_res.get("headers", {}).get("allow", "")
                risky_m = [m for m in ("TRACE", "PUT", "DELETE") if m in allow_hdr.upper()]
                if risky_m:
                    findings.append({
                        "severity": "medium",
                        "title": f"Unsafe HTTP Methods Allowed ({', '.join(risky_m)})",
                        "evidence": {"allow": allow_hdr, "port": probe_port},
                        "recommendation": "Disable unnecessary HTTP methods (TRACE/PUT/DELETE) on web servers.",
                    })
            except Exception:
                pass
            was_paths = [
                ("/.env", "critical", "Exposed .env Configuration File"),
                ("/.git/HEAD", "high", "Exposed .git/HEAD Metadata"),
                ("/phpinfo.php", "medium", "Exposed phpinfo.php Diagnostics"),
                ("/server-status", "medium", "Exposed Apache /server-status Endpoint"),
                ("/actuator/env", "high", "Exposed Spring Boot /actuator/env Endpoint"),
                ("/swagger.json", "info", "Public OpenAPI /swagger.json Specification"),
            ]
            for path, sev, title in was_paths:
                try:
                    pr = _http_probe(host, ip, probe_port, path=path, use_tls=probe_tls)
                    body_low = pr["body"].lower()
                    if pr["status_code"] == 200 and any(tok in body_low for tok in ("ref:", "=", "php", "swagger", "openapi", "propertysources", "uptime")):
                        findings.append({"severity": sev, "title": title, "evidence": {"path": path, "status": 200, "port": probe_port}, "recommendation": f"Block public access to {path}."})
                except Exception:
                    pass

    if not web_res and not open_ports:
        findings.append({
            "severity": "info",
            "title": f"No Responding HTTP/HTTPS Service on {host}" + (f":{explicit_port}" if explicit_port else ""),
            "evidence": {"ip": ip, "checks": checks},
            "recommendation": "Verify the target host/port is running and reachable from this machine.",
        })

    sorted_f = _sort_findings(findings)
    return {
        "mode": prof if is_adv else "free_basic",
        "target": f"{host}:{explicit_port}" if explicit_port else host,
        "ip": ip,
        "tls_expires_at": (https_res or {}).get("tls_expires_at"),
        "tls_protocol": (https_res or {}).get("tls_protocol"),
        "open_ports": open_ports,
        "checks": checks,
        "trurisk_score": compute_trurisk_score(sorted_f),
        "findings": sorted_f,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
    }


def scan_cidr_subnet(cidr: str) -> dict:
    """Qualys VMDR-style subnet host discovery and port audit (up to 256 hosts, 100% offline)."""
    net = ipaddress.ip_network(cidr.strip(), strict=False)
    hosts = [str(ip) for ip in list(net.hosts())[:256]] or [str(net.network_address)]
    probe_ports = [(22, "SSH"), (80, "HTTP"), (443, "HTTPS"), (445, "SMB"), (3389, "RDP"), (8080, "HTTP-Alt")]
    discovered: list[dict] = []
    findings: list[dict] = []

    def _check_host(ip_str: str):
        open_p = []
        af = socket.AF_INET6 if ":" in ip_str else socket.AF_INET
        for port, svc in probe_ports:
            s = socket.socket(af, socket.SOCK_STREAM)
            s.settimeout(0.25)
            try:
                if s.connect_ex((ip_str, port)) == 0:
                    open_p.append({"port": port, "service": svc})
            except OSError:
                pass
            finally:
                s.close()
        return (ip_str, open_p)

    with ThreadPoolExecutor(max_workers=48) as pool:
        for ip_str, open_p in pool.map(_check_host, hosts):
            if open_p:
                discovered.append({"ip": ip_str, "open_ports": open_p})
                for pinfo in open_p:
                    if pinfo["port"] in RISKY_PORTS:
                        findings.append({
                            "severity": "high",
                            "title": f"Subnet Host {ip_str} Exposes Sensitive Port {pinfo['port']} ({pinfo['service']})",
                            "evidence": {"ip": ip_str, "port": pinfo["port"], "service": pinfo["service"]},
                            "recommendation": f"Restrict {pinfo['service']} on {ip_str} via network ACLs.",
                        })

    if not discovered:
        findings.append({
            "severity": "info",
            "title": f"No Live Hosts Found on Subnet {net}",
            "evidence": {"hosts_probed": len(hosts)},
            "recommendation": "Verify subnet mask and local network reachability.",
        })

    sorted_f = _sort_findings(findings)
    return {
        "mode": "vmdr_subnet_discovery",
        "target": str(net),
        "hosts_probed": len(hosts),
        "discovered_hosts": discovered,
        "open_ports": [p for h in discovered for p in h["open_ports"]],
        "trurisk_score": compute_trurisk_score(sorted_f),
        "findings": sorted_f,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
    }


def scan_local_compliance() -> dict:
    """Qualys Policy Compliance-style local host posture & CIS baseline audit (100% offline)."""
    import subprocess

    findings: list[dict] = []
    local_ports = []
    for port, svc in COMMON_PORTS:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.2)
        try:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                local_ports.append({"port": port, "service": svc})
                if port in RISKY_PORTS:
                    findings.append({
                        "severity": "medium",
                        "title": f"Local Host Listening on Sensitive Port {port} ({svc})",
                        "evidence": {"host": "127.0.0.1", "port": port, "service": svc},
                        "recommendation": f"Confirm {svc} is bound to localhost only or restricted by host firewall.",
                    })
        except OSError:
            pass
        finally:
            s.close()

    fw_state = "Unknown"
    if platform.system() == "Windows":
        try:
            out = subprocess.check_output(["netsh", "advfirewall", "show", "allprofiles", "state"], text=True, timeout=4, errors="replace")
            if "OFF" in out.upper():
                fw_state = "Partially Disabled"
                findings.append({
                    "severity": "high",
                    "title": "CIS Host Compliance: Windows Firewall Profile Disabled",
                    "evidence": {"output": out.strip()[:200]},
                    "recommendation": "Enable Windows Defender Firewall across Domain, Private, and Public profiles.",
                })
            else:
                fw_state = "Enabled (All Profiles)"
        except Exception:
            fw_state = "Unavailable"

    if not findings:
        findings.append({
            "severity": "info",
            "title": "Host Compliance Baseline Passed (No High-Risk Local Listeners)",
            "evidence": {"os": platform.platform(), "firewall": fw_state},
            "recommendation": "Continue periodic CIS/VMDR posture audits.",
        })

    sorted_f = _sort_findings(findings)
    report = {
        "mode": "policy_compliance_audit",
        "target": f"{get_device_name()} ({platform.platform()})",
        "device_id": get_device_id(),
        "firewall_state": fw_state,
        "open_ports": local_ports,
        "trurisk_score": compute_trurisk_score(sorted_f),
        "findings": sorted_f,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
    }
    try:
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        ASSETS_FILE.write_text(json.dumps({
            "hostname": get_device_name(),
            "device_id": get_device_id(),
            "os": platform.platform(),
            "firewall": fw_state,
            "open_ports": local_ports,
            "trurisk_score": report["trurisk_score"],
            "last_audited": report["scanned_at"],
        }, indent=2), encoding="utf-8")
    except Exception:
        pass
    return report


def render_csv_report(report: dict) -> str:
    import csv
    import io

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["QID", "Severity", "CVSS", "Category", "Title", "Recommendation", "Evidence"])
    for f in report.get("findings", []):
        writer.writerow([
            f.get("qid", ""), (f.get("severity") or "").upper(), f.get("cvss", ""),
            f.get("category", ""), f.get("title", ""), f.get("recommendation", ""),
            json.dumps(f.get("evidence", {})),
        ])
    return buf.getvalue()


def _scan_text_content(rel_path: str, content: str, findings: list[dict]) -> None:
    for lineno, line in enumerate(content.splitlines()[:3000], 1):
        for sev, title, pat, rec in CODE_RULES:
            if pat.search(line):
                findings.append({
                    "severity": sev,
                    "title": f"{title} ({rel_path}:{lineno})",
                    "evidence": {"file": rel_path, "line": lineno, "snippet": line.strip()[:120]},
                    "recommendation": rec,
                })


def scan_zip_or_folder(target_path: str) -> dict:
    """Deep static security audit of a .zip archive or local source folder (Advanced)."""
    cleaned = (target_path or "").strip()
    if not cleaned:
        raise ValueError("Select a .zip file or a source folder first.")
    p = pathlib.Path(cleaned)
    if not p.exists():
        raise FileNotFoundError(f"Path not found: {target_path}")

    findings: list[dict] = []
    files_scanned = 0

    if p.is_file() and p.suffix.lower() == ".zip":
        with zipfile.ZipFile(p, "r") as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                if ".." in pathlib.PurePosixPath(info.filename).parts:
                    findings.append({"severity": "high", "title": f"Zip-Slip Path Traversal Entry ({info.filename})", "evidence": {"entry": info.filename}, "recommendation": "Sanitize archive entry paths before extraction."})
                    continue
                fname = info.filename
                low_name = fname.lower()
                if low_name.endswith((".env", "id_rsa", ".pem", ".key", ".sqlite3", ".db")):
                    findings.append({"severity": "high", "title": f"Sensitive File in Archive ({fname})", "evidence": {"file": fname, "size": info.file_size}, "recommendation": "Exclude secrets, keys, and databases from source archives."})
                if (pathlib.Path(fname).suffix.lower() in SOURCE_EXTS or pathlib.Path(fname).name.lower() == ".env") and info.file_size <= 512 * 1024:
                    files_scanned += 1
                    try:
                        txt = zf.read(info).decode("utf-8", "replace")
                        _scan_text_content(fname, txt, findings)
                    except Exception:
                        pass
    elif p.is_dir():
        for fp in p.rglob("*"):
            if not fp.is_file() or any(part in (".git", ".venv", "node_modules", "__pycache__") for part in fp.parts):
                continue
            rel = str(fp.relative_to(p))
            if fp.name.lower() in (".env", "id_rsa") or fp.suffix.lower() in (".pem", ".key"):
                findings.append({"severity": "high", "title": f"Sensitive Key/Env File ({rel})", "evidence": {"file": rel}, "recommendation": "Ensure sensitive files are gitignored and stored securely."})
            if (fp.suffix.lower() in SOURCE_EXTS or fp.name.lower() == ".env") and fp.stat().st_size <= 512 * 1024:
                files_scanned += 1
                try:
                    _scan_text_content(rel, fp.read_text(encoding="utf-8", errors="replace"), findings)
                except Exception:
                    pass
    else:
        raise ValueError("Select a .zip file or a source directory.")

    return {
        "mode": "zip_source_deep_audit",
        "target": str(p),
        "files_scanned": files_scanned,
        "findings": _sort_findings(findings),
        "scanned_at": datetime.now(timezone.utc).isoformat(),
    }


def render_html_report(report: dict) -> str:
    findings = report.get("findings", [])
    counts = {s: sum(1 for f in findings if (f.get("severity") or "").lower() == s) for s in ("critical", "high", "medium", "low", "info")}
    rows = "".join(
        f"<tr><td><b>{html.escape(f['severity'].upper())}</b></td>"
        f"<td>{html.escape(f['title'])}</td>"
        f"<td><pre>{html.escape(json.dumps(f.get('evidence', {}), indent=2))}</pre></td>"
        f"<td>{html.escape(f['recommendation'])}</td></tr>"
        for f in findings
    ) or "<tr><td colspan='4'>No findings detected.</td></tr>"
    return (
        "<!doctype html><html><head><meta charset='utf-8'><title>Cybersoft Shield VA Report</title>"
        "<style>body{font-family:system-ui,sans-serif;max-width:1020px;margin:32px auto;padding:0 20px;color:#0f172a;background:#f8fbff}"
        ".hdr{background:#e3edfb;border:1px solid #c3d7f4;border-radius:10px;padding:18px 22px;margin-bottom:16px}"
        ".pills{display:flex;gap:10px;flex-wrap:wrap;margin-top:10px}.pill{background:#fff;border:1px solid #cbddf6;border-radius:6px;padding:6px 12px;font-size:12px;font-weight:700}"
        "table{width:100%;border-collapse:collapse;background:#fff}th,td{border:1px solid #cbddf6;padding:10px;text-align:left;vertical-align:top;font-size:13px}"
        "th{background:#e6effc}pre{margin:0;white-space:pre-wrap;font-size:11px}</style></head><body>"
        "<div class='hdr'><h1 style='margin:0 0 8px'>Cybersoft Shield — Vulnerability Assessment Report</h1>"
        f"<p style='margin:0'><b>Target:</b> {html.escape(str(report.get('target')))} | <b>Mode:</b> {html.escape(str(report.get('mode')))} | "
        f"<b>Generated:</b> {html.escape(str(report.get('scanned_at')))}</p>"
        f"<div class='pills'><span class='pill'>CRITICAL: {counts['critical']}</span><span class='pill'>HIGH: {counts['high']}</span>"
        f"<span class='pill'>MEDIUM: {counts['medium']}</span><span class='pill'>LOW: {counts['low']}</span><span class='pill'>INFO: {counts['info']}</span></div></div>"
        f"<table><thead><tr><th>Severity</th><th>Finding</th><th>Evidence</th><th>Recommendation</th></tr></thead><tbody>{rows}</tbody></table>"
        "</body></html>"
    )


def _pdf_escape(text: str) -> str:
    clean = text.encode("latin-1", "replace").decode("latin-1")
    return clean.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def render_pdf_report(report: dict) -> bytes:
    """Generate a standalone multi-page PDF 1.4 report using Python stdlib only."""
    import textwrap

    findings = report.get("findings", [])
    counts = {s: sum(1 for f in findings if (f.get("severity") or "").lower() == s) for s in ("critical", "high", "medium", "low", "info")}

    lines: list[tuple[str, int, str]] = [
        ("F2", 16, "Cybersoft Shield - Vulnerability Assessment Report"),
        ("F1", 10, f"Target: {report.get('target')}   |   Mode: {report.get('mode')}"),
        ("F1", 10, f"Generated: {report.get('scanned_at')}"),
        ("F2", 10, f"Summary: CRITICAL={counts['critical']}  HIGH={counts['high']}  MEDIUM={counts['medium']}  LOW={counts['low']}  INFO={counts['info']}"),
        ("F1", 10, "-" * 92),
    ]
    if not findings:
        lines.append(("F1", 10, "No findings detected."))
    for idx, f in enumerate(findings, 1):
        sev = (f.get("severity") or "info").upper()
        for w in textwrap.wrap(f"{idx}. [{sev}] {f.get('title', '')}", width=88):
            lines.append(("F2", 10, w))
        for w in textwrap.wrap(f"Recommendation: {f.get('recommendation', '')}", width=90):
            lines.append(("F1", 9, "   " + w))
        ev_str = json.dumps(f.get("evidence", {}), ensure_ascii=True)
        for w in textwrap.wrap(f"Evidence: {ev_str[:260]}", width=90):
            lines.append(("F1", 9, "   " + w))
        lines.append(("F1", 6, ""))

    pages_ops: list[list[str]] = [[]]
    y = 755
    for font, size, txt in lines:
        step = size + 5
        if y - step < 52:
            pages_ops.append([])
            y = 755
        pages_ops[-1].append(f"BT /{font} {size} Tf 48 {y} Td ({_pdf_escape(txt)}) Tj ET")
        y -= step

    objects: list[bytes] = []
    # 1: Catalog, 2: Pages, 3: F1 Helvetica, 4: F2 Helvetica-Bold
    objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
    page_ids = [5 + i * 2 for i in range(len(pages_ops))]
    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects.append(f"2 0 obj\n<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>\nendobj\n".encode("ascii"))
    objects.append(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n")
    objects.append(b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n")

    for i, ops in enumerate(pages_ops):
        p_id = 5 + i * 2
        c_id = p_id + 1
        stream_bytes = "\n".join(ops).encode("latin-1", "replace")
        objects.append(
            f"{p_id} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {c_id} 0 R >>\nendobj\n".encode("ascii")
        )
        objects.append(
            f"{c_id} 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream\nendobj\n"
        )

    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii"))
    return bytes(out)


def _api_post(server_url: str, path: str, payload: dict) -> dict:
    req = urllib.request.Request(
        server_url.rstrip("/") + path,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = json.loads(exc.read().decode("utf-8", "replace") or "{}")
        raise RuntimeError(body.get("detail") or f"HTTP {exc.code}") from exc


def launch_gui() -> None:
    if platform.system() == "Windows":
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass

    import tkinter as tk
    from tkinter import filedialog, messagebox, scrolledtext, ttk

    THEMES = {
        "light": {
            "bg": "#eef4fc", "card": "#ffffff", "card2": "#e6effc", "border": "#cbddf6",
            "sidebar": "#e3edfb", "side_border": "#c3d7f4", "side_hover": "#d9e7fb",
            "side_active": "#cfe0fc", "side_bar": "#1d4ed8", "side_fg": "#334155",
            "side_hi": "#0f296b", "side_muted": "#5b7091",
            "fg": "#0f172a", "muted": "#475569", "accent": "#1d4ed8", "accent_hover": "#1e40af",
            "accent_fg": "#ffffff", "badge_bg": "#dbeafe", "badge_fg": "#1e40af",
            "input_bg": "#f8fbff", "code_bg": "#f2f7fe", "code_fg": "#0f172a",
            "tree_bg": "#ffffff", "tree_fg": "#0f172a", "tree_head": "#e6effc",
        },
        "dark": {
            "bg": "#080d1a", "card": "#0f172a", "card2": "#16223b", "border": "#1e2f4f",
            "sidebar": "#0b1222", "side_border": "#1a2845", "side_hover": "#121e38",
            "side_active": "#16284c", "side_bar": "#3b82f6", "side_fg": "#94a3b8",
            "side_hi": "#e0ecff", "side_muted": "#64748b",
            "fg": "#f1f5f9", "muted": "#94a3b8", "accent": "#2563eb", "accent_hover": "#3b82f6",
            "accent_fg": "#ffffff", "badge_bg": "#172554", "badge_fg": "#93c5fd",
            "input_bg": "#091020", "code_bg": "#080e1c", "code_fg": "#cbd5e1",
            "tree_bg": "#0f172a", "tree_fg": "#f1f5f9", "tree_head": "#15223d",
        },
    }

    root = tk.Tk()
    root.title(f"Cybersoft Shield Desktop VA  v{APP_VERSION}")
    root.geometry("1160x800")
    root.minsize(960, 660)

    style = ttk.Style(root)
    if "clam" in style.theme_names():
        style.theme_use("clam")

    current_theme = ["light"]
    last_report: dict | None = None
    server_var = tk.StringVar(value=DEFAULT_SERVER_URL)
    lic_status_var = tk.StringVar()
    side_mode_var = tk.StringVar()
    summary_var = tk.StringVar(value="Ready — Enter a URL/LAN IP or select a ZIP/source folder.")

    def pal() -> dict:
        return THEMES[current_theme[0]]

    def refresh_license_banner() -> None:
        cert = load_local_license()
        if cert:
            lic_status_var.set(f"ADVANCED LICENSE ACTIVE  ·  {cert['license_key']}  ·  {cert.get('device_name')} (Offline Verified)")
            side_mode_var.set("PRO LICENSED · OFFLINE")
        else:
            lic_status_var.set("FREE BASIC MODE  ·  Activate a single-device key for 20-Port LAN & ZIP/Source Deep Audits")
            side_mode_var.set("FREE BASIC MODE")

    # Root layout: Left Sidebar + 1px Divider + Right Workspace
    sidebar = tk.Frame(root, width=248)
    sidebar.pack(side="left", fill="y")
    sidebar.pack_propagate(False)

    side_divider = tk.Frame(root, width=1)
    side_divider.pack(side="left", fill="y")

    right_area = tk.Frame(root)
    right_area.pack(side="right", fill="both", expand=True)

    # Sidebar brand header
    brand_box = tk.Frame(sidebar, padx=16, pady=18)
    brand_box.pack(fill="x")
    brand_row = tk.Frame(brand_box)
    brand_row.pack(fill="x")
    brand_badge = tk.Label(brand_row, text="CS", font=("Segoe UI", 10, "bold"), width=3, pady=4)
    brand_badge.pack(side="left", padx=(0, 10))
    brand_text = tk.Frame(brand_row)
    brand_text.pack(side="left", fill="x", expand=True)
    brand_title = tk.Label(brand_text, text="CYBERSOFT SHIELD", font=("Segoe UI", 10, "bold"), anchor="w")
    brand_title.pack(fill="x")
    brand_sub = tk.Label(brand_text, text="ENTERPRISE VA SUITE", font=("Segoe UI", 7, "bold"), anchor="w")
    brand_sub.pack(fill="x")

    brand_sep = tk.Frame(sidebar, height=1)
    brand_sep.pack(fill="x", padx=14, pady=(0, 12))

    nav_items: dict[str, tuple[tk.Frame, tk.Frame, tk.Button]] = {}
    nav_sec_labels: list[tk.Label] = []
    pages: dict[str, tk.Frame] = {}
    active_page = ["scan"]

    def show_page(key: str) -> None:
        active_page[0] = key
        for frame in pages.values():
            frame.pack_forget()
        pages[key].pack(fill="both", expand=True)
        p = pal()
        for k, (row, bar, btn) in nav_items.items():
            is_act = k == key
            bg = p["side_active"] if is_act else p["sidebar"]
            fg = p["side_hi"] if is_act else p["side_fg"]
            row.configure(bg=bg)
            bar.configure(bg=p["side_bar"] if is_act else bg)
            btn.configure(bg=bg, fg=fg, activebackground=p["side_hover"], activeforeground=p["side_hi"])

    def _add_nav_section(title: str) -> None:
        lbl = tk.Label(sidebar, text=title, font=("Segoe UI", 7, "bold"), anchor="w", padx=18, pady=4)
        lbl.pack(fill="x", pady=(6, 2))
        nav_sec_labels.append(lbl)

    def _add_nav_item(key: str, icon: str, label: str) -> None:
        row = tk.Frame(sidebar, cursor="hand2")
        row.pack(fill="x", padx=10, pady=2)
        bar = tk.Frame(row, width=4)
        bar.pack(side="left", fill="y", pady=4)
        btn = tk.Button(
            row, text=f"  {icon}   {label}", anchor="w", relief="flat", bd=0,
            font=("Segoe UI", 9, "bold"), padx=10, pady=9, cursor="hand2",
            command=lambda k=key: show_page(k),
        )
        btn.pack(side="left", fill="x", expand=True)

        def on_enter(_e):
            if active_page[0] != key:
                p = pal()
                row.configure(bg=p["side_hover"])
                bar.configure(bg=p["side_hover"])
                btn.configure(bg=p["side_hover"], fg=p["side_hi"])

        def on_leave(_e):
            if active_page[0] != key:
                p = pal()
                row.configure(bg=p["sidebar"])
                bar.configure(bg=p["sidebar"])
                btn.configure(bg=p["sidebar"], fg=p["side_fg"])

        for w in (row, btn):
            w.bind("<Enter>", on_enter)
            w.bind("<Leave>", on_leave)

        nav_items[key] = (row, bar, btn)

    _add_nav_section("ASSESSMENT TOOLS")
    _add_nav_item("scan", "◉", "VMDR / Web Scanner")
    _add_nav_item("zip", "◈", "ZIP & Source SAST")
    _add_nav_item("assets", "⛨", "Asset & Compliance")
    _add_nav_item("schedule", "⏱", "Scheduled Scans")
    _add_nav_section("LICENSING & SYSTEM")
    _add_nav_item("license", "★", "License & Device")

    side_foot = tk.Frame(sidebar, padx=14, pady=14)
    side_foot.pack(side="bottom", fill="x")

    side_status_card = tk.Frame(side_foot, padx=10, pady=9, bd=0, highlightthickness=1)
    side_status_card.pack(fill="x", pady=(0, 10))
    side_mode_lbl = tk.Label(side_status_card, textvariable=side_mode_var, font=("Segoe UI", 8, "bold"), anchor="w")
    side_mode_lbl.pack(fill="x")
    side_dev_lbl = tk.Label(side_status_card, text=f"Host: {get_device_name()}", font=("Segoe UI", 8), anchor="w")
    side_dev_lbl.pack(fill="x", pady=(2, 0))

    def _self_sha256() -> str | None:
        try:
            target_file = pathlib.Path(sys.executable if getattr(sys, "frozen", False) else __file__)
            return hashlib.sha256(target_file.read_bytes()).hexdigest()
        except Exception:
            return None

    def _apply_downloaded_update(base_url: str, latest: str) -> None:
        import subprocess
        import tempfile

        is_frozen_win = getattr(sys, "frozen", False) and platform.system() == "Windows"
        dl_path = "/api/desktop/download/windows" if is_frozen_win else "/api/desktop/download/script"
        url = base_url + dl_path
        with urllib.request.urlopen(url, timeout=30) as resp:
            payload = resp.read()
        if is_frozen_win:
            if not payload.startswith(b"MZ"):
                raise RuntimeError("Downloaded file is not a valid Windows executable.")
            exe_path = pathlib.Path(sys.executable).resolve()
            new_path = exe_path.with_suffix(".exe.new")
            new_path.write_bytes(payload)
            bat_path = pathlib.Path(tempfile.gettempdir()) / "cs_shield_update.bat"
            bat_path.write_text(
                "@echo off\r\n"
                "timeout /t 2 /nobreak >nul\r\n"
                f'move /y "{new_path}" "{exe_path}" >nul\r\n'
                f'start "" "{exe_path}"\r\n'
                f'del "%~f0"\r\n',
                encoding="utf-8",
            )
            subprocess.Popen(["cmd", "/c", str(bat_path)], creationflags=0x08000000)
            root.after(0, root.destroy)
        else:
            script_path = pathlib.Path(__file__).resolve()
            script_path.write_bytes(payload)
            root.after(0, lambda: messagebox.showinfo("Updated", f"Updated to v{latest}. Restarting application..."))
            subprocess.Popen([sys.executable, str(script_path)])
            root.after(150, root.destroy)

    def check_updates() -> None:
        upd_btn.configure(state="disabled", text="Checking...")
        base_url = server_var.get().rstrip("/")

        def worker():
            try:
                with urllib.request.urlopen(base_url + "/api/desktop/version", timeout=6) as r:
                    info = json.loads(r.read().decode("utf-8"))
                latest = info.get("version", APP_VERSION)
                remote_sha = info.get("build_sha256") if getattr(sys, "frozen", False) else info.get("script_sha256")
                local_sha = _self_sha256()
                has_update = (latest != APP_VERSION) or (remote_sha and local_sha and remote_sha != local_sha)

                def on_result():
                    upd_btn.configure(state="normal", text="↻   Check for Updates")
                    if not has_update:
                        messagebox.showinfo("Up to Date", f"You are running the latest build (v{APP_VERSION}).")
                        return
                    notes = info.get("notes", "")
                    if messagebox.askyesno("Update Available", f"New version v{latest} is available!\n\n{notes}\n\nDownload and install now?"):
                        upd_btn.configure(state="disabled", text="Updating...")
                        summary_var.set(f"Downloading update v{latest}...")

                        def dl_worker():
                            try:
                                _apply_downloaded_update(base_url, latest)
                            except Exception as exc:
                                err_msg = str(exc)
                                root.after(0, lambda: (upd_btn.configure(state="normal", text="↻   Check for Updates"), summary_var.set("Update failed."), messagebox.showerror("Update Failed", err_msg)))

                        threading.Thread(target=dl_worker, daemon=True).start()

                root.after(0, on_result)
            except Exception:
                root.after(0, lambda: (upd_btn.configure(state="normal", text="↻   Check for Updates"), messagebox.showwarning("Offline / Unreachable", "Could not reach the update server. Connect to the internet to check for updates.")))

        threading.Thread(target=worker, daemon=True).start()

    upd_btn = tk.Button(side_foot, text="↻   Check for Updates", relief="flat", bd=0, font=("Segoe UI", 9, "bold"), pady=8, cursor="hand2", command=check_updates)
    upd_btn.pack(fill="x")
    side_ver = tk.Label(side_foot, text=f"v{APP_VERSION} · Offline Engine Ready", font=("Segoe UI", 8), anchor="center")
    side_ver.pack(fill="x", pady=(8, 0))

    # Top Header Bar inside right_area
    header = tk.Frame(right_area, padx=20, pady=12)
    header.pack(fill="x")
    lic_lbl = tk.Label(header, textvariable=lic_status_var, font=("Segoe UI", 9, "bold"), anchor="w")
    lic_lbl.pack(side="left", fill="x", expand=True)

    theme_btn = tk.Button(header, text="Dark Mode", relief="flat", bd=1, font=("Segoe UI", 9, "bold"), padx=12, pady=4, cursor="hand2")
    theme_btn.pack(side="right")

    main_container = tk.Frame(right_area, padx=20, pady=12)
    main_container.pack(fill="both", expand=True)

    # KPI Cards Strip helper
    kpi_counts = {s: tk.StringVar(value="0") for s in ("trurisk", "critical", "high", "medium", "low", "extra")}
    kpi_labels_meta = [
        ("trurisk", "TRURISK / 1000", "#1d4ed8"),
        ("critical", "CRITICAL", "#dc2626"), ("high", "HIGH", "#ea580c"),
        ("medium", "MEDIUM", "#ca8a04"), ("low", "LOW", "#2563eb"),
        ("extra", "PORTS / FILES", "#059669"),
    ]

    themed_widgets: list[tuple[str, tk.Widget]] = []

    def reg(kind: str, w: tk.Widget):
        themed_widgets.append((kind, w))
        return w

    def _build_kpi_row(parent) -> tk.Frame:
        row = reg("bg", tk.Frame(parent))
        row.pack(fill="x", pady=(0, 10))
        for idx, (k, title, accent) in enumerate(kpi_labels_meta):
            card = reg("card", tk.Frame(row, bd=1, relief="solid", padx=10, pady=8))
            card.pack(side="left", fill="x", expand=True, padx=(0 if idx == 0 else 6, 0))
            lbl_t = reg("muted", tk.Label(card, text=title, font=("Segoe UI", 8, "bold"), anchor="w"))
            lbl_t.pack(fill="x")
            lbl_v = tk.Label(card, textvariable=kpi_counts[k], font=("Segoe UI", 16, "bold"), fg=accent, anchor="w")
            lbl_v.pack(fill="x")
            reg("card_fg_keep", lbl_v)
        return row

    def _build_results_panel(parent) -> tuple[ttk.Treeview, scrolledtext.ScrolledText, list[dict]]:
        _build_kpi_row(parent)
        tcard = reg("card", tk.Frame(parent, bd=1, relief="solid", padx=2, pady=2))
        tcard.pack(fill="both", expand=True, pady=(0, 10))
        cols = ("qid", "severity", "cvss", "finding", "recommendation")
        tree = ttk.Treeview(tcard, columns=cols, show="headings", height=10)
        tree.heading("qid", text="QID")
        tree.heading("severity", text="Severity")
        tree.heading("cvss", text="CVSS")
        tree.heading("finding", text="Finding")
        tree.heading("recommendation", text="Recommendation")
        tree.column("qid", width=90, anchor="center", stretch=False)
        tree.column("severity", width=85, anchor="center", stretch=False)
        tree.column("cvss", width=55, anchor="center", stretch=False)
        tree.column("finding", width=340, anchor="w")
        tree.column("recommendation", width=310, anchor="w")
        tree.tag_configure("critical", background="#fef2f2", foreground="#991b1b")
        tree.tag_configure("high", background="#fff7ed", foreground="#9a3412")
        tree.tag_configure("medium", background="#fefce8", foreground="#854d0e")
        tree.tag_configure("low", background="#eff6ff", foreground="#1e40af")
        tree.tag_configure("info", background="#f8fafc", foreground="#334155")

        vsb = ttk.Scrollbar(tcard, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=vsb.set)
        tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")

        reg("label", tk.Label(parent, text="Selected Finding Evidence & Proof", font=("Segoe UI", 9, "bold"), anchor="w")).pack(fill="x")
        detail = scrolledtext.ScrolledText(parent, height=7, font=("Consolas", 9), relief="solid", bd=1)
        detail.pack(fill="x", pady=(4, 8))
        reg("code", detail)
        findings_ref: list[dict] = []

        def on_select(_evt=None):
            sel = tree.selection()
            if not sel:
                return
            idx = int(sel[0])
            if 0 <= idx < len(findings_ref):
                detail.delete("1.0", "end")
                detail.insert("end", json.dumps(findings_ref[idx], indent=2))

        tree.bind("<<TreeviewSelect>>", on_select)
        return tree, detail, findings_ref

    def _populate_results(tree: ttk.Treeview, detail: scrolledtext.ScrolledText, findings_ref: list[dict], report: dict) -> None:
        tree.delete(*tree.get_children())
        detail.delete("1.0", "end")
        findings_ref.clear()
        findings = report.get("findings", [])
        findings_ref.extend(findings)
        for idx, f in enumerate(findings):
            sev = (f.get("severity") or "info").lower()
            tree.insert("", "end", iid=str(idx), values=(
                f.get("qid", "QID-0000"), sev.upper(), f.get("cvss", "0.0"), f.get("title", ""), f.get("recommendation", "")
            ), tags=(sev,))
        if findings:
            tree.selection_set("0")
            detail.insert("end", json.dumps(findings[0], indent=2))
        else:
            detail.insert("end", json.dumps(report, indent=2))
        kpi_counts["trurisk"].set(str(report.get("trurisk_score", compute_trurisk_score(findings))))
        for s in ("critical", "high", "medium", "low"):
            kpi_counts[s].set(str(sum(1 for f in findings if f.get("severity") == s)))
        extra_val = len(report.get("open_ports", [])) if "open_ports" in report else report.get("files_scanned", 0)
        kpi_counts["extra"].set(str(extra_val))
        summary_var.set(f"Completed scan on {report.get('target')}  ·  TruRisk {kpi_counts['trurisk'].get()}/1000  ·  {len(findings)} finding(s)")

    def export_csv() -> None:
        if not last_report:
            messagebox.showinfo("No Report", "Run a scan first.")
            return
        fp = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV Report", "*.csv")])
        if fp:
            pathlib.Path(fp).write_text(render_csv_report(last_report), encoding="utf-8")
            messagebox.showinfo("Saved", f"CSV report saved to {fp}")

    def export_pdf() -> None:
        if not last_report:
            messagebox.showinfo("No Report", "Run a scan first.")
            return
        fp = filedialog.asksaveasfilename(defaultextension=".pdf", filetypes=[("PDF Report", "*.pdf")])
        if fp:
            pathlib.Path(fp).write_bytes(render_pdf_report(last_report))
            messagebox.showinfo("Saved", f"PDF report saved to {fp}")

    def export_html() -> None:
        if not last_report:
            messagebox.showinfo("No Report", "Run a scan first.")
            return
        fp = filedialog.asksaveasfilename(defaultextension=".html", filetypes=[("HTML Report", "*.html")])
        if fp:
            pathlib.Path(fp).write_text(render_html_report(last_report), encoding="utf-8")
            messagebox.showinfo("Saved", f"HTML report saved to {fp}")

    def export_json() -> None:
        if not last_report:
            messagebox.showinfo("No Report", "Run a scan first.")
            return
        fp = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON Report", "*.json")])
        if fp:
            pathlib.Path(fp).write_text(json.dumps(last_report, indent=2), encoding="utf-8")
            messagebox.showinfo("Saved", f"JSON report saved to {fp}")

    # Page 1: Web & Local Network VA
    p1 = reg("bg", tk.Frame(main_container))
    pages["scan"] = p1
    reg("heading", tk.Label(p1, text="Web & Local Network Vulnerability Assessment", font=("Segoe UI", 16, "bold"), anchor="w")).pack(fill="x")
    reg("muted", tk.Label(p1, text="Scan public websites, localhost, or private LAN hosts (192.168.x.x / 10.x.x.x) — works 100% offline.", font=("Segoe UI", 9), anchor="w")).pack(fill="x", pady=(2, 12))

    ctrl1 = reg("card", tk.Frame(p1, bd=1, relief="solid", padx=14, pady=12))
    ctrl1.pack(fill="x", pady=(0, 12))
    target_var = tk.StringVar(value="http://127.0.0.1:3000")
    mode_var = tk.StringVar(value="basic")
    reg("label", tk.Label(ctrl1, text="Target URL, Hostname, or LAN IP", font=("Segoe UI", 9, "bold"), anchor="w")).pack(fill="x")
    r1_in = reg("card_inner", tk.Frame(ctrl1))
    r1_in.pack(fill="x", pady=(4, 8))
    e1 = reg("input", tk.Entry(r1_in, textvariable=target_var, font=("Consolas", 10), relief="solid", bd=1))
    e1.pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 10))
    run_btn1 = reg("btn_primary", tk.Button(r1_in, text="Run Scan", relief="flat", bd=0, font=("Segoe UI", 10, "bold"), padx=18, pady=7, cursor="hand2"))
    run_btn1.pack(side="right")

    r1_mode = reg("card_inner", tk.Frame(ctrl1))
    r1_mode.pack(fill="x")
    rb1 = reg("radio", tk.Radiobutton(r1_mode, text="Free Basic (Synced Web)", variable=mode_var, value="basic", font=("Segoe UI", 9)))
    rb1.pack(side="left", padx=(0, 8))
    rb_was = reg("radio", tk.Radiobutton(r1_mode, text="Qualys WAS Deep", variable=mode_var, value="was", font=("Segoe UI", 9)))
    rb_was.pack(side="left", padx=(0, 8))
    rb2 = reg("radio", tk.Radiobutton(r1_mode, text="VMDR 20-Port / Subnet CIDR", variable=mode_var, value="advanced", font=("Segoe UI", 9)))
    rb2.pack(side="left")
    reg("btn_sec", tk.Button(r1_mode, text="CSV", relief="flat", bd=1, font=("Segoe UI", 9), padx=8, pady=3, cursor="hand2", command=export_csv)).pack(side="right", padx=(4, 0))
    reg("btn_sec", tk.Button(r1_mode, text="JSON", relief="flat", bd=1, font=("Segoe UI", 9), padx=8, pady=3, cursor="hand2", command=export_json)).pack(side="right", padx=(4, 0))
    reg("btn_sec", tk.Button(r1_mode, text="HTML", relief="flat", bd=1, font=("Segoe UI", 9), padx=8, pady=3, cursor="hand2", command=export_html)).pack(side="right", padx=(4, 0))
    reg("btn_sec", tk.Button(r1_mode, text="Export PDF", relief="flat", bd=1, font=("Segoe UI", 9, "bold"), padx=9, pady=3, cursor="hand2", command=export_pdf)).pack(side="right")

    pbar1_slot = reg("bg", tk.Frame(p1))
    pbar1_slot.pack(fill="x")
    pbar1 = ttk.Progressbar(pbar1_slot, mode="indeterminate")
    tree1, detail1, fref1 = _build_results_panel(p1)

    def run_net_scan() -> None:
        nonlocal last_report
        prof = mode_var.get()
        adv = prof in ("advanced", "was", "full")
        if adv and not load_local_license():
            messagebox.showwarning("License Required", "Advanced / Qualys WAS / VMDR Subnet scans require an activated single-device license key.")
            return
        target_str = target_var.get().strip()
        if not target_str:
            messagebox.showwarning("Target Required", "Enter a URL, hostname, LAN IP, or CIDR subnet (e.g. 192.168.1.0/24).")
            return
        run_btn1.configure(state="disabled", text="Scanning...")
        summary_var.set(f"Scanning {target_str} ({prof.upper()})...")
        pbar1.pack(fill="x", pady=(0, 8))
        pbar1.start(12)

        def worker():
            nonlocal last_report
            try:
                res = scan_host(target_str, advanced=adv, profile=prof)
                last_report = res
                root.after(0, lambda: (pbar1.stop(), pbar1.pack_forget(), run_btn1.configure(state="normal", text="Run Scan"), _populate_results(tree1, detail1, fref1, res)))
            except Exception as exc:
                err_msg = str(exc)
                root.after(0, lambda: (pbar1.stop(), pbar1.pack_forget(), run_btn1.configure(state="normal", text="Run Scan"), summary_var.set("Scan failed."), messagebox.showerror("Scan Error", err_msg)))

        threading.Thread(target=worker, daemon=True).start()

    run_btn1.configure(command=run_net_scan)
    e1.bind("<Return>", lambda _e: run_net_scan())

    # Page 2: ZIP / Source Deep Audit
    p2 = reg("bg", tk.Frame(main_container))
    pages["zip"] = p2
    reg("heading", tk.Label(p2, text="ZIP Archive & Source Code Deep Audit", font=("Segoe UI", 16, "bold"), anchor="w")).pack(fill="x")
    reg("muted", tk.Label(p2, text="Inspect source .zip archives or project folders offline for hardcoded secrets, private keys, and code vulnerabilities.", font=("Segoe UI", 9), anchor="w")).pack(fill="x", pady=(2, 12))

    ctrl2 = reg("card", tk.Frame(p2, bd=1, relief="solid", padx=14, pady=12))
    ctrl2.pack(fill="x", pady=(0, 12))
    zip_var = tk.StringVar()
    r2_in = reg("card_inner", tk.Frame(ctrl2))
    r2_in.pack(fill="x")
    e2 = reg("input", tk.Entry(r2_in, textvariable=zip_var, font=("Consolas", 10), relief="solid", bd=1))
    e2.pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 8))
    reg("btn_sec", tk.Button(r2_in, text="Select .zip", relief="flat", bd=1, font=("Segoe UI", 9), padx=10, pady=6, cursor="hand2", command=lambda: zip_var.set(filedialog.askopenfilename(filetypes=[("ZIP Archives", "*.zip")]) or zip_var.get()))).pack(side="left", padx=3)
    reg("btn_sec", tk.Button(r2_in, text="Select Folder", relief="flat", bd=1, font=("Segoe UI", 9), padx=10, pady=6, cursor="hand2", command=lambda: zip_var.set(filedialog.askdirectory() or zip_var.get()))).pack(side="left", padx=3)
    run_btn2 = reg("btn_primary", tk.Button(r2_in, text="Run Deep Audit", relief="flat", bd=0, font=("Segoe UI", 10, "bold"), padx=16, pady=6, cursor="hand2"))
    run_btn2.pack(side="left", padx=(6, 0))

    r2_foot = reg("card_inner", tk.Frame(ctrl2))
    r2_foot.pack(fill="x", pady=(8, 0))
    reg("btn_sec", tk.Button(r2_foot, text="Export JSON", relief="flat", bd=1, font=("Segoe UI", 9), padx=10, pady=3, cursor="hand2", command=export_json)).pack(side="right", padx=(6, 0))
    reg("btn_sec", tk.Button(r2_foot, text="Export HTML", relief="flat", bd=1, font=("Segoe UI", 9), padx=10, pady=3, cursor="hand2", command=export_html)).pack(side="right", padx=(6, 0))
    reg("btn_sec", tk.Button(r2_foot, text="Export PDF", relief="flat", bd=1, font=("Segoe UI", 9, "bold"), padx=10, pady=3, cursor="hand2", command=export_pdf)).pack(side="right")

    pbar2_slot = reg("bg", tk.Frame(p2))
    pbar2_slot.pack(fill="x")
    pbar2 = ttk.Progressbar(pbar2_slot, mode="indeterminate")
    tree2, detail2, fref2 = _build_results_panel(p2)

    def run_zip_scan() -> None:
        nonlocal last_report
        if not load_local_license():
            messagebox.showwarning("License Required", "ZIP & Source Code Deep Audit requires an activated Advanced license key.")
            return
        zp = zip_var.get().strip()
        if not zp:
            messagebox.showwarning("Path Required", "Select a .zip archive or source folder first.")
            return
        run_btn2.configure(state="disabled", text="Auditing...")
        summary_var.set(f"Auditing {zp}...")
        pbar2.pack(fill="x", pady=(0, 8))
        pbar2.start(12)

        def worker():
            nonlocal last_report
            try:
                res = scan_zip_or_folder(zp)
                last_report = res
                root.after(0, lambda: (pbar2.stop(), pbar2.pack_forget(), run_btn2.configure(state="normal", text="Run Deep Audit"), _populate_results(tree2, detail2, fref2, res)))
            except Exception as exc:
                err_msg = str(exc)
                root.after(0, lambda: (pbar2.stop(), pbar2.pack_forget(), run_btn2.configure(state="normal", text="Run Deep Audit"), summary_var.set("Audit failed."), messagebox.showerror("Audit Error", err_msg)))

        threading.Thread(target=worker, daemon=True).start()

    run_btn2.configure(command=run_zip_scan)
    e2.bind("<Return>", lambda _e: run_zip_scan())

    # Page 3: Asset Inventory & Policy Compliance (Qualys VMDR/PC)
    p_assets = reg("bg", tk.Frame(main_container))
    pages["assets"] = p_assets
    reg("heading", tk.Label(p_assets, text="Asset Inventory & Policy Compliance (CIS / VMDR)", font=("Segoe UI", 16, "bold"), anchor="w")).pack(fill="x")
    reg("muted", tk.Label(p_assets, text="Audit local host posture, Windows Firewall, listening ports, and TruRisk score — 100% offline.", font=("Segoe UI", 9), anchor="w")).pack(fill="x", pady=(2, 12))

    acard = reg("card", tk.Frame(p_assets, bd=1, relief="solid", padx=14, pady=12))
    acard.pack(fill="x", pady=(0, 12))
    arow = reg("card_inner", tk.Frame(acard))
    arow.pack(fill="x")
    reg("label", tk.Label(arow, text=f"Local Asset: {get_device_name()}  ·  {platform.platform()}", font=("Segoe UI", 9, "bold"), anchor="w")).pack(side="left", fill="x", expand=True)
    run_btn_assets = reg("btn_primary", tk.Button(arow, text="Run Host Compliance Audit", relief="flat", bd=0, font=("Segoe UI", 9, "bold"), padx=14, pady=6, cursor="hand2"))
    run_btn_assets.pack(side="right")
    reg("btn_sec", tk.Button(arow, text="CSV", relief="flat", bd=1, font=("Segoe UI", 9), padx=8, pady=5, cursor="hand2", command=export_csv)).pack(side="right", padx=(0, 6))
    reg("btn_sec", tk.Button(arow, text="HTML", relief="flat", bd=1, font=("Segoe UI", 9), padx=8, pady=5, cursor="hand2", command=export_html)).pack(side="right", padx=(0, 6))
    reg("btn_sec", tk.Button(arow, text="PDF", relief="flat", bd=1, font=("Segoe UI", 9, "bold"), padx=8, pady=5, cursor="hand2", command=export_pdf)).pack(side="right", padx=(0, 6))

    tree_assets, detail_assets, fref_assets = _build_results_panel(p_assets)

    def run_assets_audit() -> None:
        nonlocal last_report
        run_btn_assets.configure(state="disabled", text="Auditing...")
        summary_var.set("Running local CIS / host compliance audit...")

        def worker():
            nonlocal last_report
            try:
                res = scan_local_compliance()
                last_report = res
                root.after(0, lambda: (run_btn_assets.configure(state="normal", text="Run Host Compliance Audit"), _populate_results(tree_assets, detail_assets, fref_assets, res)))
            except Exception as exc:
                err_msg = str(exc)
                root.after(0, lambda: (run_btn_assets.configure(state="normal", text="Run Host Compliance Audit"), messagebox.showerror("Compliance Error", err_msg)))

        threading.Thread(target=worker, daemon=True).start()

    run_btn_assets.configure(command=run_assets_audit)

    # Page 4: Scheduled Scans (Date & Time)
    p_sched = reg("bg", tk.Frame(main_container))
    pages["schedule"] = p_sched
    reg("heading", tk.Label(p_sched, text="Scheduled Vulnerability Scans", font=("Segoe UI", 16, "bold"), anchor="w")).pack(fill="x")
    reg("muted", tk.Label(p_sched, text="Schedule automated Web, LAN, or ZIP/Source scans by date and time (runs offline while app is open).", font=("Segoe UI", 9), anchor="w")).pack(fill="x", pady=(2, 12))

    scard = reg("card", tk.Frame(p_sched, bd=1, relief="solid", padx=14, pady=12))
    scard.pack(fill="x", pady=(0, 12))

    default_dt = datetime.now() + timedelta(minutes=5)
    sched_target_var = tk.StringVar(value="http://127.0.0.1:3000")
    sched_type_var = tk.StringVar(value="basic")
    sched_date_var = tk.StringVar(value=default_dt.strftime("%Y-%m-%d"))
    sched_time_var = tk.StringVar(value=default_dt.strftime("%H:%M"))
    sched_repeat_var = tk.StringVar(value="once")

    reg("label", tk.Label(scard, text="Target URL, LAN IP, or ZIP/Folder Path", font=("Segoe UI", 9, "bold"), anchor="w")).pack(fill="x")
    sr1 = reg("card_inner", tk.Frame(scard))
    sr1.pack(fill="x", pady=(4, 8))
    reg("input", tk.Entry(sr1, textvariable=sched_target_var, font=("Consolas", 10), relief="solid", bd=1)).pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 8))
    reg("btn_sec", tk.Button(sr1, text="Pick .zip", relief="flat", bd=1, font=("Segoe UI", 9), padx=10, pady=6, cursor="hand2", command=lambda: sched_target_var.set(filedialog.askopenfilename(filetypes=[("ZIP Archives", "*.zip")]) or sched_target_var.get()))).pack(side="left", padx=2)

    sr2 = reg("card_inner", tk.Frame(scard))
    sr2.pack(fill="x", pady=(0, 8))
    reg("label", tk.Label(sr2, text="Date (YYYY-MM-DD):", font=("Segoe UI", 9, "bold"))).pack(side="left")
    reg("input", tk.Entry(sr2, textvariable=sched_date_var, width=13, font=("Consolas", 10), relief="solid", bd=1)).pack(side="left", ipady=5, padx=(6, 14))
    reg("label", tk.Label(sr2, text="Time (HH:MM):", font=("Segoe UI", 9, "bold"))).pack(side="left")
    reg("input", tk.Entry(sr2, textvariable=sched_time_var, width=8, font=("Consolas", 10), relief="solid", bd=1)).pack(side="left", ipady=5, padx=(6, 14))
    reg("label", tk.Label(sr2, text="Repeat:", font=("Segoe UI", 9, "bold"))).pack(side="left")
    for rval, rlbl in [("once", "Once"), ("daily", "Daily"), ("weekly", "Weekly")]:
        reg("radio", tk.Radiobutton(sr2, text=rlbl, variable=sched_repeat_var, value=rval, font=("Segoe UI", 9))).pack(side="left", padx=4)

    sr3 = reg("card_inner", tk.Frame(scard))
    sr3.pack(fill="x")
    reg("label", tk.Label(sr3, text="Scan Mode:", font=("Segoe UI", 9, "bold"))).pack(side="left", padx=(0, 8))
    for stval, stlbl in [("basic", "Free Basic"), ("advanced", "Advanced (20-Port)"), ("zip", "ZIP / Source Audit")]:
        reg("radio", tk.Radiobutton(sr3, text=stlbl, variable=sched_type_var, value=stval, font=("Segoe UI", 9))).pack(side="left", padx=6)

    sched_tcard = reg("card", tk.Frame(p_sched, bd=1, relief="solid", padx=2, pady=2))
    sched_tcard.pack(fill="both", expand=True, pady=(0, 10))
    scols = ("id", "target", "type", "next_run", "repeat", "status", "result")
    sched_tree = ttk.Treeview(sched_tcard, columns=scols, show="headings", height=10)
    for cname, chead, cw in [("id", "ID", 70), ("target", "Target", 240), ("type", "Type", 90), ("next_run", "Scheduled Date & Time", 150), ("repeat", "Repeat", 75), ("status", "Status", 90), ("result", "Last Run / Report", 210)]:
        sched_tree.heading(cname, text=chead)
        sched_tree.column(cname, width=cw, anchor="w" if cname in ("target", "result") else "center")
    sched_vsb = ttk.Scrollbar(sched_tcard, orient="vertical", command=sched_tree.yview)
    sched_tree.configure(yscrollcommand=sched_vsb.set)
    sched_tree.pack(side="left", fill="both", expand=True)
    sched_vsb.pack(side="right", fill="y")

    def _refresh_sched_tree() -> None:
        sched_tree.delete(*sched_tree.get_children())
        for row in load_schedules():
            sched_tree.insert("", "end", iid=row["id"], values=(
                row["id"], row["target"], row["scan_type"].upper(), row["next_run"], row["repeat"].title(), row["status"].title(), row.get("last_summary", "Pending"),
            ))

    def add_schedule() -> None:
        tgt = sched_target_var.get().strip()
        if not tgt:
            messagebox.showwarning("Target Required", "Enter a target URL, LAN IP, or ZIP/folder path.")
            return
        stype = sched_type_var.get()
        if stype in ("advanced", "zip") and not load_local_license():
            messagebox.showwarning("License Required", "Advanced and ZIP scheduled scans require an activated license key.")
            return
        try:
            dt = parse_schedule_datetime(sched_date_var.get(), sched_time_var.get())
        except ValueError as exc:
            messagebox.showerror("Invalid Date / Time", str(exc))
            return
        rows = load_schedules()
        job = {
            "id": uuid.uuid4().hex[:6].upper(),
            "target": tgt,
            "scan_type": stype,
            "next_run": dt.strftime("%Y-%m-%d %H:%M"),
            "repeat": sched_repeat_var.get(),
            "status": "scheduled",
            "last_summary": "Waiting",
        }
        rows.append(job)
        save_schedules(rows)
        _refresh_sched_tree()
        summary_var.set(f"Scheduled {stype.upper()} scan for {tgt} at {job['next_run']} ({job['repeat']}).")

    def _run_sched_job(job_id: str) -> None:
        rows = load_schedules()
        idx = next((i for i, r in enumerate(rows) if r["id"] == job_id), None)
        if idx is None:
            return
        job = dict(rows[idx])
        rows[idx]["status"] = "running"
        save_schedules(rows)
        _refresh_sched_tree()
        summary_var.set(f"Running scheduled scan {job['id']} on {job['target']}...")

        def worker():
            nonlocal last_report
            try:
                res = execute_scheduled_scan(job, save_report=True)
                last_report = res
                cnt = len(res.get("findings", []))
                msg = f"{cnt} finding(s) · HTML saved"
                status_val = "scheduled"
            except Exception as exc:
                msg = f"Error: {exc}"
                status_val = "error"

            def finish():
                cur = load_schedules()
                for r in cur:
                    if r["id"] == job_id:
                        try:
                            cur_dt = datetime.strptime(r["next_run"], "%Y-%m-%d %H:%M")
                        except ValueError:
                            cur_dt = datetime.now()
                        nxt = compute_next_run(cur_dt, r.get("repeat", "once"))
                        if nxt and status_val != "error":
                            r["next_run"] = nxt.strftime("%Y-%m-%d %H:%M")
                            r["status"] = "scheduled"
                        else:
                            r["status"] = "completed" if status_val == "scheduled" else "error"
                        r["last_summary"] = msg
                save_schedules(cur)
                _refresh_sched_tree()
                summary_var.set(f"Scheduled scan {job_id}: {msg}")

            root.after(0, finish)

        threading.Thread(target=worker, daemon=True).start()

    def run_selected_sched() -> None:
        sel = sched_tree.selection()
        if not sel:
            messagebox.showinfo("Select Job", "Select a scheduled scan from the list.")
            return
        _run_sched_job(sel[0])

    def delete_selected_sched() -> None:
        sel = sched_tree.selection()
        if not sel:
            return
        rows = [r for r in load_schedules() if r["id"] not in sel]
        save_schedules(rows)
        _refresh_sched_tree()

    reg("btn_primary", tk.Button(sr3, text="Schedule Scan", relief="flat", bd=0, font=("Segoe UI", 9, "bold"), padx=14, pady=5, cursor="hand2", command=add_schedule)).pack(side="right")
    s_actions = reg("bg", tk.Frame(p_sched))
    s_actions.pack(fill="x")
    reg("btn_sec", tk.Button(s_actions, text="Run Selected Now", relief="flat", bd=1, font=("Segoe UI", 9, "bold"), padx=12, pady=5, cursor="hand2", command=run_selected_sched)).pack(side="left", padx=(0, 8))
    reg("btn_sec", tk.Button(s_actions, text="Delete Selected", relief="flat", bd=1, font=("Segoe UI", 9), padx=12, pady=5, cursor="hand2", command=delete_selected_sched)).pack(side="left")
    reg("btn_sec", tk.Button(s_actions, text="Export HTML", relief="flat", bd=1, font=("Segoe UI", 9), padx=10, pady=5, cursor="hand2", command=export_html)).pack(side="right", padx=(6, 0))
    reg("btn_sec", tk.Button(s_actions, text="Export PDF", relief="flat", bd=1, font=("Segoe UI", 9, "bold"), padx=10, pady=5, cursor="hand2", command=export_pdf)).pack(side="right")

    def _tick_scheduler() -> None:
        now = datetime.now()
        for r in load_schedules():
            if r.get("status") == "scheduled":
                try:
                    due = datetime.strptime(r["next_run"], "%Y-%m-%d %H:%M")
                    if due <= now:
                        _run_sched_job(r["id"])
                except ValueError:
                    pass
        root.after(15000, _tick_scheduler)

    # Page 4: License & Device Binding
    p3 = reg("bg", tk.Frame(main_container))
    pages["license"] = p3
    reg("heading", tk.Label(p3, text="Single-Device License & Device Transfer", font=("Segoe UI", 16, "bold"), anchor="w")).pack(fill="x")
    reg("muted", tk.Label(p3, text="Activate once to store a signed offline certificate on this device, or transfer your license to a new PC.", font=("Segoe UI", 9), anchor="w")).pack(fill="x", pady=(2, 12))

    lcard = reg("card", tk.Frame(p3, bd=1, relief="solid", padx=20, pady=18))
    lcard.pack(fill="x")
    key_var = tk.StringVar()
    email_var = tk.StringVar()
    reg("label", tk.Label(lcard, text=f"This Device ID:  {get_device_id()}   ({get_device_name()})", font=("Consolas", 9, "bold"), anchor="w")).pack(fill="x", pady=(0, 10))
    for lbl_txt, var in [("Update & License Server URL", server_var), ("License Key (CSVA-XXXX-XXXX-XXXX)", key_var), ("Purchase Email (required for device transfer)", email_var)]:
        reg("label", tk.Label(lcard, text=lbl_txt, font=("Segoe UI", 9, "bold"), anchor="w")).pack(fill="x", pady=(6, 2))
        reg("input", tk.Entry(lcard, textvariable=var, font=("Consolas", 10), relief="solid", bd=1)).pack(fill="x", ipady=6)

    def activate_lic() -> None:
        try:
            res = _api_post(server_var.get(), "/api/desktop/licenses/activate", {
                "license_key": key_var.get().strip(), "device_id": get_device_id(), "device_name": get_device_name(),
            })
            save_local_license(res["certificate"])
            refresh_license_banner()
            messagebox.showinfo("Activated", "License activated and signed certificate saved for offline use.")
        except Exception as exc:
            messagebox.showerror("Activation Failed", str(exc))

    def transfer_lic() -> None:
        try:
            res = _api_post(server_var.get(), "/api/desktop/licenses/transfer", {
                "license_key": key_var.get().strip(), "email": email_var.get().strip(),
                "new_device_id": get_device_id(), "new_device_name": get_device_name(),
            })
            save_local_license(res["certificate"])
            refresh_license_banner()
            messagebox.showinfo("Transferred", "License transferred to this PC and activated offline.")
        except Exception as exc:
            messagebox.showerror("Transfer Failed", str(exc))

    lbtns = reg("card_inner", tk.Frame(lcard))
    lbtns.pack(fill="x", pady=(14, 0))
    reg("btn_primary", tk.Button(lbtns, text="Activate on This Device", relief="flat", bd=0, font=("Segoe UI", 10, "bold"), padx=16, pady=7, cursor="hand2", command=activate_lic)).pack(side="left", padx=(0, 10))
    reg("btn_sec", tk.Button(lbtns, text="Transfer License to This Device", relief="flat", bd=1, font=("Segoe UI", 10), padx=16, pady=7, cursor="hand2", command=transfer_lic)).pack(side="left")

    # Bottom status bar
    status_bar = reg("card", tk.Label(right_area, textvariable=summary_var, anchor="w", padx=16, pady=6, font=("Segoe UI", 9)))
    status_bar.pack(fill="x", side="bottom")

    def apply_desktop_theme() -> None:
        p = pal()
        root.configure(bg=p["bg"])
        right_area.configure(bg=p["bg"])
        main_container.configure(bg=p["bg"])
        sidebar.configure(bg=p["sidebar"])
        side_divider.configure(bg=p["side_border"])
        brand_box.configure(bg=p["sidebar"])
        brand_row.configure(bg=p["sidebar"])
        brand_text.configure(bg=p["sidebar"])
        brand_badge.configure(bg=p["accent"], fg=p["accent_fg"])
        brand_title.configure(bg=p["sidebar"], fg=p["side_hi"])
        brand_sub.configure(bg=p["sidebar"], fg=p["side_muted"])
        brand_sep.configure(bg=p["side_border"])
        for lbl in nav_sec_labels:
            lbl.configure(bg=p["sidebar"], fg=p["side_muted"])
        side_foot.configure(bg=p["sidebar"])
        side_status_card.configure(bg=p["card"], highlightbackground=p["side_border"])
        side_mode_lbl.configure(bg=p["card"], fg=p["accent"])
        side_dev_lbl.configure(bg=p["card"], fg=p["muted"])
        side_ver.configure(bg=p["sidebar"], fg=p["side_muted"])
        upd_btn.configure(bg=p["badge_bg"], fg=p["badge_fg"], activebackground=p["side_active"], activeforeground=p["side_hi"])
        header.configure(bg=p["card"], highlightbackground=p["border"], highlightthickness=1)
        lic_lbl.configure(bg=p["card"], fg=p["fg"])
        theme_btn.configure(bg=p["card2"], fg=p["fg"], highlightbackground=p["border"], text="Light Mode" if current_theme[0] == "dark" else "Dark Mode")

        style.configure("Treeview", background=p["tree_bg"], fieldbackground=p["tree_bg"], foreground=p["tree_fg"], rowheight=28, font=("Segoe UI", 9), borderwidth=0)
        style.configure("Treeview.Heading", background=p["tree_head"], foreground=p["fg"], font=("Segoe UI", 9, "bold"), relief="flat")
        sev_tags = {
            "light": {
                "critical": ("#fef2f2", "#991b1b"), "high": ("#fff7ed", "#9a3412"),
                "medium": ("#fefce8", "#854d0e"), "low": ("#eff6ff", "#1e40af"), "info": ("#f8fafc", "#334155"),
            },
            "dark": {
                "critical": ("#2a1215", "#fca5a5"), "high": ("#2c1810", "#fdba74"),
                "medium": ("#26200d", "#fde047"), "low": ("#10203a", "#93c5fd"), "info": ("#131d31", "#cbd5e1"),
            },
        }[current_theme[0]]
        for t in (tree1, tree2, tree_assets):
            for sev_name, (tbg, tfg) in sev_tags.items():
                t.tag_configure(sev_name, background=tbg, foreground=tfg)

        for kind, w in themed_widgets:
            if kind == "bg":
                w.configure(bg=p["bg"])
            elif kind == "card":
                w.configure(bg=p["card"], highlightbackground=p["border"], highlightthickness=1, bd=0)
            elif kind == "card_inner":
                w.configure(bg=p["card"])
            elif kind == "heading":
                w.configure(bg=p["bg"], fg=p["fg"])
            elif kind == "muted":
                parent_bg = p["card"] if w.master not in (p1, p2, p_assets, p_sched, p3) else p["bg"]
                w.configure(bg=parent_bg, fg=p["muted"])
            elif kind == "label":
                parent_bg = p["bg"] if w.master in (p1, p2, p_assets, p_sched, p3) else p["card"]
                w.configure(bg=parent_bg, fg=p["fg"])
            elif kind == "card_fg_keep":
                w.configure(bg=p["card"])
            elif kind == "input":
                w.configure(bg=p["input_bg"], fg=p["fg"], insertbackground=p["fg"], highlightbackground=p["border"], highlightthickness=1, bd=0)
            elif kind == "code":
                w.configure(bg=p["code_bg"], fg=p["code_fg"], insertbackground=p["fg"], highlightbackground=p["border"], highlightthickness=1, bd=0)
            elif kind == "btn_primary":
                w.configure(bg=p["accent"], fg=p["accent_fg"], activebackground=p["accent_hover"], activeforeground=p["accent_fg"])
            elif kind == "btn_sec":
                w.configure(bg=p["card2"], fg=p["fg"], highlightbackground=p["border"], highlightthickness=1)
            elif kind == "radio":
                w.configure(bg=p["card"], fg=p["fg"], selectcolor=p["card2"], activebackground=p["card"])
        show_page(active_page[0])

    def toggle_theme() -> None:
        current_theme[0] = "dark" if current_theme[0] == "light" else "light"
        apply_desktop_theme()

    theme_btn.configure(command=toggle_theme)
    refresh_license_banner()
    _refresh_sched_tree()
    apply_desktop_theme()
    root.after(5000, _tick_scheduler)
    root.mainloop()


if __name__ == "__main__":
    if "--cli" in sys.argv:
        target = sys.argv[2] if len(sys.argv) > 2 else "http://127.0.0.1:3000"
        print(json.dumps(scan_host(target, advanced=bool(load_local_license())), indent=2))
    else:
        launch_gui()

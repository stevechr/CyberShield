"""
Free Security Tools API — URL Spam/Phishing Checker & In-Memory File Malware Scanner.
No login required; files are scanned in memory only and never persisted to disk.
"""
import hashlib
import ipaddress
import math
import re
import socket
import ssl
from collections import Counter
from urllib.parse import urlparse
from fastapi import APIRouter, File, HTTPException, Request, UploadFile
from pydantic import BaseModel, Field
from app.config import settings
from app.free_scan_api import _client_ip, _enforce_rate_limit
from app.malware_engine import scan_with_clamav
from app.scanner import UnsafeTarget, normalize_hostname, resolve_public

router = APIRouter(prefix="/api/tools", tags=["free-security-tools"])
MAX_UPLOAD = 25 * 1024 * 1024

_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "rb.gy", "is.gd", "cutt.ly", "shorturl.at"}
_SUSPICIOUS_TLDS = {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click", ".work", ".zip", ".mov", ".loan", ".win"}
_PHISH_KEYWORDS = (
    "login", "signin", "verify", "update-account", "secure-", "wallet", "suspend",
    "confirm", "banking", "paypal", "apple-id", "microsoft", "claim", "prize", "free-gift", "urgent",
)
_EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


class UrlCheckIn(BaseModel):
    url: str = Field(min_length=4, max_length=1000)


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    sample = data[:65536]
    counts = Counter(sample)
    total = len(sample)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _detect_magic(data: bytes) -> str:
    if data.startswith(b"MZ"):
        return "Windows Executable (PE/MZ)"
    if data.startswith(b"\x7fELF"):
        return "Linux Executable (ELF)"
    if data[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return "macOS Binary (Mach-O)"
    if data.startswith(b"%PDF-"):
        return "PDF Document"
    if data.startswith(b"PK\x03\x04"):
        return "ZIP / Office OpenXML Archive"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG Image"
    if data.startswith(b"\xff\xd8\xff"):
        return "JPEG Image"
    if data.startswith(b"GIF87a") or data.startswith(b"GIF89a"):
        return "GIF Image"
    if data.lstrip().startswith(b"#!") or b"<script" in data[:2048].lower():
        return "Script / Active Markup"
    return "Data / Text"


@router.post("/url-check")
def check_url_spam(payload: UrlCheckIn, request: Request):
    """Analyze a URL for spam, phishing, and legitimacy signals without executing active payloads."""
    _enforce_rate_limit(_client_ip(request), limit=20, window_sec=60)
    raw = payload.url.strip()
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urlparse(raw)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        raise HTTPException(422, "Enter a valid http:// or https:// URL.")

    signals: list[dict] = []
    score = 0
    host = parsed.hostname.lower().rstrip(".")

    if parsed.username or parsed.password or "@" in parsed.netloc:
        score += 35
        signals.append({"severity": "high", "label": "Embedded credentials / @ in URL", "detail": "Attackers use user@host syntax to obscure the real destination."})

    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        pass

    if is_ip:
        score += 30
        signals.append({"severity": "high", "label": "Raw IP address URL", "detail": f"URL points directly to IP {host} instead of a registered domain."})
    if scheme == "http":
        score += 15
        signals.append({"severity": "medium", "label": "Unencrypted HTTP", "detail": "URL uses plaintext http:// instead of https://."})
    if "xn--" in host:
        score += 25
        signals.append({"severity": "high", "label": "Punycode / IDN domain", "detail": "Domain contains xn-- encoding, sometimes used for homograph spoofing."})
    if host in _SHORTENERS:
        score += 20
        signals.append({"severity": "medium", "label": "URL shortener", "detail": f"{host} masks the final destination URL."})
    if any(host.endswith(tld) for tld in _SUSPICIOUS_TLDS):
        score += 20
        signals.append({"severity": "medium", "label": "High-abuse TLD", "detail": "Domain uses a TLD frequently associated with spam or disposable phishing campaigns."})
    if host.count(".") >= 4:
        score += 15
        signals.append({"severity": "medium", "label": "Deep subdomain nesting", "detail": f"Hostname has {host.count('.')} dots, common in phishing subdomains."})
    if len(raw) > 120:
        score += 10
        signals.append({"severity": "low", "label": "Unusually long URL", "detail": f"URL length is {len(raw)} characters."})

    path_and_q = f"{host}{parsed.path}?{parsed.query}".lower()
    kw_hits = [k for k in _PHISH_KEYWORDS if k in path_and_q]
    if kw_hits:
        score += min(25, 10 * len(kw_hits))
        signals.append({"severity": "medium", "label": "Phishing / urgency keywords", "detail": f"Matched terms: {', '.join(kw_hits[:4])}."})

    dns_resolved = False
    tls_valid = False
    tls_issuer = None
    if not is_ip:
        try:
            norm_host = normalize_hostname(host)
            ips = resolve_public(norm_host)
            dns_resolved = bool(ips)
            try:
                with socket.create_connection((ips[0], 443), timeout=4) as sock:
                    sock.settimeout(4)
                    with ssl.create_default_context().wrap_socket(sock, server_hostname=norm_host) as tls:
                        cert = tls.getpeercert()
                        tls_valid = True
                        issuer = dict(x[0] for x in cert.get("issuer", ())) if cert else {}
                        tls_issuer = issuer.get("organizationName") or issuer.get("commonName")
            except Exception:
                if scheme == "https":
                    score += 15
                    signals.append({"severity": "medium", "label": "TLS certificate invalid or unreachable", "detail": "Could not verify a trusted HTTPS certificate on port 443."})
        except UnsafeTarget as exc:
            score += 25
            signals.append({"severity": "high", "label": "DNS / Target check failed", "detail": str(exc)})

    if dns_resolved and tls_valid and not signals:
        signals.append({"severity": "info", "label": "Valid DNS & trusted TLS", "detail": f"Domain resolves publicly and presents a valid TLS certificate ({tls_issuer or 'Trusted CA'})."})

    score = min(100, score)
    verdict = "spam_or_phishing" if score >= 55 else ("suspicious" if score >= 25 else "legitimate")
    return {
        "url": raw,
        "hostname": host,
        "verdict": verdict,
        "risk_score": score,
        "dns_resolved": dns_resolved,
        "tls_valid": tls_valid,
        "tls_issuer": tls_issuer,
        "signals": signals,
    }


@router.post("/file-scan")
async def free_file_malware_scan(request: Request, file: UploadFile = File(...)):
    """Free in-memory file virus & malware scanner (static signatures + ClamAV when available)."""
    _enforce_rate_limit(_client_ip(request), limit=15, window_sec=60)
    name = (file.filename or "upload.bin").replace("\\", "/").split("/")[-1][:255]
    data = await file.read(MAX_UPLOAD + 1)
    if len(data) > MAX_UPLOAD:
        raise HTTPException(413, "Maximum file size is 25 MB.")
    if not data:
        raise HTTPException(422, "Uploaded file is empty.")

    sha256 = hashlib.sha256(data).hexdigest()
    md5 = hashlib.md5(data).hexdigest()
    detected_type = _detect_magic(data)
    ext = ("." + name.rsplit(".", 1)[-1].lower()) if "." in name else ""

    findings: list[dict] = []
    score = 0

    if _EICAR in data:
        score = 100
        findings.append({"severity": "critical", "label": "EICAR Malware Test Signature", "detail": "File contains the standard EICAR antivirus test string."})

    # Double-extension check (e.g. invoice.pdf.exe)
    parts = name.lower().split(".")
    exec_exts = {"exe", "dll", "scr", "bat", "cmd", "ps1", "vbs", "js", "hta", "msi", "pif", "com"}
    if len(parts) >= 3 and parts[-1] in exec_exts:
        score += 65
        findings.append({"severity": "high", "label": "Double file extension", "detail": f"Filename '{name}' disguises an executable .{parts[-1]} extension."})
    elif ext.lstrip(".") in exec_exts:
        score += 20
        findings.append({"severity": "medium", "label": "Executable / script file type", "detail": f"Extension {ext} can execute code on a host."})

    # Magic-byte vs extension spoofing
    if detected_type.startswith("Windows Executable") and ext not in (".exe", ".dll", ".sys", ".scr", ".cpl"):
        score += 55
        findings.append({"severity": "critical", "label": "Disguised executable (MZ header)", "detail": f"File claims '{ext or 'no extension'}' but begins with Windows PE/MZ executable bytes."})
    if detected_type.startswith("Linux Executable") and ext in (".pdf", ".jpg", ".png", ".txt", ".docx"):
        score += 55
        findings.append({"severity": "critical", "label": "Disguised Linux ELF binary", "detail": f"File claims '{ext}' but contains ELF executable headers."})

    # Static suspicious payload indicators
    low = data[:262144].lower()
    suspicious_patterns = [
        (b"powershell", b"-enc", "Obfuscated PowerShell command (-enc)"),
        (b"invoke-expression", b"", "PowerShell Invoke-Expression execution"),
        (b"wscript.shell", b"", "Windows Script Host execution object"),
        (b"eval(atob(", b"", "Base64-obfuscated JavaScript eval(atob)"),
        (b"eval(base64_decode(", b"", "Base64-obfuscated PHP eval(base64_decode)"),
        (b"cmd.exe /c", b"", "Embedded shell command execution (cmd.exe /c)"),
    ]
    for p1, p2, label in suspicious_patterns:
        if p1 in low and (not p2 or p2 in low):
            score += 35
            findings.append({"severity": "high", "label": label, "detail": "Suspicious script execution or obfuscation pattern found in file contents."})

    if detected_type == "PDF Document" and (b"/javascript" in low or b"/openaction" in low or b"/launch" in low):
        score += 30
        findings.append({"severity": "medium", "label": "PDF active action / JavaScript", "detail": "PDF contains /JavaScript, /OpenAction, or /Launch triggers."})

    entropy = _shannon_entropy(data)
    if entropy > 7.4 and detected_type.startswith(("Windows Executable", "Linux Executable")):
        score += 20
        findings.append({"severity": "medium", "label": "High-entropy packed binary", "detail": f"Shannon entropy is {entropy:.2f}/8.0, common in packed or encrypted binaries."})

    clamav = scan_with_clamav(data, settings.clamd_host, settings.clamd_port, timeout=1)
    if clamav.get("verdict") == "malicious":
        score = 100
        findings.append({"severity": "critical", "label": "ClamAV signature match", "detail": clamav.get("evidence")})

    score = min(100, score)
    verdict = "malicious" if score >= 60 else ("suspicious" if score >= 25 else "clean")
    return {
        "filename": name,
        "size_bytes": len(data),
        "sha256": sha256,
        "md5": md5,
        "detected_type": detected_type,
        "entropy": round(entropy, 2),
        "verdict": verdict,
        "risk_score": score,
        "clamav": clamav,
        "findings": findings,
    }


class EmailSecIn(BaseModel):
    domain: str = Field(min_length=3, max_length=255)


@router.post("/email-security")
def check_email_security(payload: EmailSecIn, request: Request):
    """Free DNS SPF & DMARC email-spoofing protection check."""
    import dns.resolver
    from app.scanner import extract_hostname_from_target, UnsafeTarget

    _enforce_rate_limit(_client_ip(request))
    try:
        domain = extract_hostname_from_target(payload.domain)
    except UnsafeTarget as exc:
        raise HTTPException(422, str(exc))

    def _txt(name: str) -> list[str]:
        try:
            ans = dns.resolver.resolve(name, "TXT", lifetime=4)
            return [b"".join(r.strings).decode("utf-8", "replace") for r in ans]
        except Exception:
            return []

    root_txt = _txt(domain)
    dmarc_txt = _txt(f"_dmarc.{domain}")
    spf_records = [t for t in root_txt if "v=spf1" in t.lower()]
    dmarc_records = [t for t in dmarc_txt if "v=dmarc1" in t.lower()]

    findings = []
    score = 0
    if not spf_records:
        score += 40
        findings.append({"severity": "high", "label": "SPF record missing", "detail": f"No v=spf1 TXT record found on {domain}; attackers may spoof emails from your domain."})
    elif any("+all" in r.lower() for r in spf_records):
        score += 35
        findings.append({"severity": "high", "label": "Permissive SPF (+all)", "detail": "SPF allows any server to send mail (+all). Use ~all or -all."})
    if not dmarc_records:
        score += 40
        findings.append({"severity": "high", "label": "DMARC record missing", "detail": f"No v=DMARC1 record found at _dmarc.{domain}."})
    elif any("p=none" in r.lower() for r in dmarc_records):
        score += 15
        findings.append({"severity": "medium", "label": "DMARC in monitor-only mode (p=none)", "detail": "Upgrade DMARC policy to p=quarantine or p=reject for active spoofing protection."})

    verdict = "malicious" if score >= 60 else ("suspicious" if score >= 15 else "clean")
    return {
        "domain": domain,
        "spf": spf_records,
        "dmarc": dmarc_records,
        "verdict": verdict,
        "risk_score": score,
        "findings": findings,
    }

import hashlib, ipaddress, socket, ssl, time
from datetime import datetime, timezone
from app.config import settings

class UnsafeTarget(ValueError): pass

def normalize_hostname(value: str) -> str:
    host = value.strip().rstrip(".").lower()
    if not host or "://" in host or "/" in host or ":" in host or "@" in host:
        raise UnsafeTarget("Enter a hostname only, without URL, path, port or credentials.")
    try: host = host.encode("idna").decode("ascii")
    except UnicodeError as exc: raise UnsafeTarget("Invalid hostname.") from exc
    if len(host)>253 or "." not in host: raise UnsafeTarget("A fully qualified domain name is required.")
    for label in host.split("."):
        if not label or len(label)>63 or label.startswith("-") or label.endswith("-") or not all(c.isalnum() or c=="-" for c in label):
            raise UnsafeTarget("Invalid hostname.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise UnsafeTarget("IP address targets are not supported in this profile.")
    return host

def resolve_public(hostname: str) -> list[str]:
    try: rows = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc: raise UnsafeTarget("DNS resolution failed.") from exc
    addresses = sorted({row[4][0] for row in rows})
    if not addresses: raise UnsafeTarget("No A/AAAA records found.")
    parsed = [ipaddress.ip_address(a.split("%",1)[0]) for a in addresses]
    if any(not ip.is_global for ip in parsed):
        raise UnsafeTarget("Target resolves to a non-public address and is blocked.")
    return addresses

def _read_head(sock, host):
    req = (f"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: CybersoftShield-SafeAssessment/1.0\r\nConnection: close\r\n\r\n").encode("ascii")
    sock.sendall(req)
    data=b""
    while len(data)<settings.scan_max_response_bytes:
        chunk=sock.recv(min(4096,settings.scan_max_response_bytes-len(data)))
        if not chunk: break
        data+=chunk
        if b"\r\n\r\n" in data: break
    lines=data.split(b"\r\n\r\n",1)[0].decode("iso-8859-1","replace").split("\r\n")
    code=None
    if lines:
        p=lines[0].split()
        if len(p)>1 and p[1].isdigit(): code=int(p[1])
    headers={}
    for line in lines[1:]:
        if ":" in line:
            k,v=line.split(":",1); headers[k.strip().lower()]=v.strip()
    return code,headers

def _probe(host, ip, port, verify_tls=True):
    started=time.monotonic()
    raw=socket.create_connection((ip,port),timeout=settings.scan_connect_timeout)
    try:
        raw.settimeout(settings.scan_total_timeout)
        if port==443:
            ctx=ssl.create_default_context() if verify_tls else ssl._create_unverified_context()
            with ctx.wrap_socket(raw,server_hostname=host) as tls:
                cert=tls.getpeercert()
                code,headers=_read_head(tls,host)
                expiry=cert.get("notAfter")
                days=int((ssl.cert_time_to_seconds(expiry)-datetime.now(timezone.utc).timestamp())/86400) if expiry else None
                return {"port":port,"status_code":code,"headers":headers,"tls":True,
                        "tls_days_left":days,"latency_ms":int((time.monotonic()-started)*1000)}
        code,headers=_read_head(raw,host)
        return {"port":port,"status_code":code,"headers":headers,"tls":False,
                "latency_ms":int((time.monotonic()-started)*1000)}
    finally: raw.close()

def run_safe_assessment(hostname):
    host=normalize_hostname(hostname)
    addresses=resolve_public(host)
    ip=addresses[0]  # pin the socket connection to a previously validated public IP
    checks=[]; findings=[]
    def add(title,severity,description,evidence,recommendation):
        fp=hashlib.sha256((host+"|"+title).encode()).hexdigest()
        findings.append({"fingerprint":fp,"title":title,"severity":severity,"confidence":"high",
                         "description":description,"evidence":evidence,"recommendation":recommendation})
    try:
        https=_probe(host,ip,443); checks.append({"type":"https_head","status":"passed","evidence":https})
    except ssl.SSLCertVerificationError as exc:
        try:
            https=_probe(host,ip,443,verify_tls=False)
            checks.append({"type":"https_head","status":"failed","evidence":{
                "reason":"certificate_validation_failed","verification_error":type(exc).__name__,
                "status_code":https.get("status_code"),"tls_days_left":https.get("tls_days_left")}})
            days=https.get("tls_days_left")
            if days is not None and days<0:
                add("TLS certificate expired","critical","HTTPS endpoint presented an expired certificate.",
                    {"days_expired":abs(days)},"Renew the certificate and verify the complete chain.")
            else:
                add("TLS certificate validation failed","high","HTTPS certificate validation failed.",
                    {"verification_error":type(exc).__name__,"days_remaining":days},
                    "Install a valid certificate issued by a trusted CA and verify the full certificate chain.")
        except (OSError,ssl.SSLError,TimeoutError) as fallback_exc:
            https=None; checks.append({"type":"https_head","status":"failed","evidence":{"reason":type(fallback_exc).__name__}})
    except (OSError,ssl.SSLError,TimeoutError) as exc:
        https=None; checks.append({"type":"https_head","status":"failed","evidence":{"reason":type(exc).__name__}})
    try:
        http=_probe(host,ip,80); checks.append({"type":"http_head","status":"passed","evidence":http})
    except (OSError,ssl.SSLError,TimeoutError) as exc:
        http=None; checks.append({"type":"http_head","status":"failed","evidence":{"reason":type(exc).__name__}})
    if https:
        days=https.get("tls_days_left"); headers=https.get("headers",{})
        if days is not None and days<0:
            add("TLS certificate expired","critical","HTTPS endpoint presented an expired certificate.",
                {"days_expired":abs(days)},"Renew the certificate and verify the complete chain.")
        elif days is not None and 0<=days<=14:
            add("TLS certificate nearing expiry","high","TLS certificate expires within 14 days.",
                {"days_remaining":days},"Renew the certificate and configure expiry monitoring.")
        for header,title,sev,rec in [
            ("strict-transport-security","HTTP Strict Transport Security missing","medium","After confirming HTTPS is deployed correctly, configure an appropriate HSTS policy."),
            ("content-security-policy","Content Security Policy missing","low","Define a restrictive Content-Security-Policy appropriate for the application."),
            ("x-content-type-options","X-Content-Type-Options missing","low","Set X-Content-Type-Options: nosniff."),
            ("referrer-policy","Referrer-Policy missing","info","Set a Referrer-Policy suitable for the site's privacy requirements.")]:
            if header not in headers:
                add(title,sev,f"HTTPS response did not include {header}.",{"observed_headers":sorted(headers)} ,rec)
    if http and https and http.get("status_code") in (200,301,302,307,308):
        loc=http.get("headers",{}).get("location","")
        if not loc.lower().startswith("https://"):
            add("HTTP endpoint does not clearly redirect to HTTPS","medium",
                "HTTP response did not demonstrate a redirect to HTTPS.",
                {"http_status":http.get("status_code"),"location":loc},
                "Redirect HTTP requests to HTTPS and ensure cookies are Secure.")
    return {"hostname":host,"resolved_addresses":addresses,"checks":checks,
            "findings":findings,"completed_at":datetime.now(timezone.utc).isoformat()}

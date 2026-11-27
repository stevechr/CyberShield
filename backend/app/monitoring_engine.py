import socket, ssl, time, ipaddress
from datetime import datetime, timezone
import dns.resolver
from app.scanner import normalize_hostname, resolve_public

def _head(host, ip, port, verify_tls=True):
    started=time.monotonic()
    raw=socket.create_connection((ip,port),timeout=5)
    try:
        raw.settimeout(8)
        if port==443:
            context=ssl.create_default_context() if verify_tls else ssl._create_unverified_context()
            tls=context.wrap_socket(raw,server_hostname=host)
            cert=tls.getpeercert()
            expires=cert.get("notAfter")
            days=None
            if expires:
                days=int((ssl.cert_time_to_seconds(expires)-datetime.now(timezone.utc).timestamp())/86400)
            sock=tls
        else:
            cert=None; days=None; sock=raw
        sock.sendall((f"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: CybersoftShield-Monitor/2.0\r\nConnection: close\r\n\r\n").encode())
        data=b""
        while len(data)<16384:
            chunk=sock.recv(min(2048,16384-len(data)))
            if not chunk: break
            data+=chunk
            if b"\r\n\r\n" in data: break
        head=data.split(b"\r\n\r\n",1)[0].decode("iso-8859-1","replace").split("\r\n")
        parts=head[0].split() if head else []
        code=int(parts[1]) if len(parts)>1 and parts[1].isdigit() else None
        headers={}
        for line in head[1:]:
            if ":" in line:
                k,v=line.split(":",1); headers[k.strip().lower()]=v.strip()
        return {"status_code":code,"headers":headers,"tls_days_left":days,
                "latency_ms":int((time.monotonic()-started)*1000)}
    finally:
        try: sock.close()
        except Exception: raw.close()

def run_monitoring(hostname):
    host=normalize_hostname(hostname)
    ips=resolve_public(host)
    ip=ips[0]
    evidence={"hostname":host,"resolved_addresses":ips,"checked_at":datetime.now(timezone.utc).isoformat()}
    checks=[]
    dns_status="up"
    for record in ("A","AAAA","MX","NS","TXT"):
        try:
            ans=dns.resolver.resolve(host,record,lifetime=4)
            values=[str(x).strip('"') for x in ans]
            checks.append({"type":"dns_"+record.lower(),"status":"passed","evidence":{"records":values[:30]}})
        except Exception as exc:
            # AAAA and MX may legitimately be absent; do not report as outage.
            state="not_present" if record in ("AAAA","MX") else "warning"
            checks.append({"type":"dns_"+record.lower(),"status":state,"evidence":{"reason":type(exc).__name__}})
    try:
        https=_head(host,ip,443)
        checks.append({"type":"https","status":"passed" if https["status_code"] and https["status_code"]<500 else "warning","evidence":https})
        if https["tls_days_left"] is not None and https["tls_days_left"]<=14:
            checks.append({"type":"tls_expiry","status":"warning","evidence":{"days_remaining":https["tls_days_left"]}})
    except ssl.SSLCertVerificationError as exc:
        # Read expiry metadata through an unverified TLS handshake only to report certificate state.
        try:
            tls_meta=_head(host,ip,443,verify_tls=False)
            https=None
            checks.append({"type":"https","status":"failed","evidence":{"reason":"certificate_verification_failed",
                "verification_error":type(exc).__name__,"tls_days_left":tls_meta.get("tls_days_left")}})
            checks.append({"type":"tls_validation","status":"failed","evidence":{"reason":type(exc).__name__,
                "tls_days_left":tls_meta.get("tls_days_left")}})
        except Exception:
            https=None; checks.append({"type":"https","status":"failed","evidence":{"reason":type(exc).__name__}})
    except Exception as exc:
        https=None; checks.append({"type":"https","status":"failed","evidence":{"reason":type(exc).__name__}})
    try:
        http=_head(host,ip,80)
        checks.append({"type":"http","status":"passed" if http["status_code"] else "warning","evidence":http})
    except Exception as exc:
        http=None; checks.append({"type":"http","status":"warning","evidence":{"reason":type(exc).__name__}})
    state="up" if https and https["status_code"] and https["status_code"]<500 else "degraded"
    if https is None and http is None: state="down"
    evidence["state"]=state
    return {"state":state,"checks":checks,"evidence":evidence}

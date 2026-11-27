import shutil, subprocess, xml.etree.ElementTree as ET
from app.scanner import normalize_hostname, resolve_public

def run_nmap_safe(hostname):
    """Low-impact service inventory only: no NSE scripts, no exploit checks."""
    binary=shutil.which("nmap")
    if not binary:
        return {"engine":"nmap","status":"not_configured","services":[]}
    host=normalize_hostname(hostname)
    ips=resolve_public(host)
    ip=ips[0]
    command=[binary,"-Pn","-sT","-sV","--version-light","--top-ports","100","-T2",
             "--scan-delay","20ms","--max-retries","1","--host-timeout","120s","-oX","-",ip]
    try:
        result=subprocess.run(command,capture_output=True,text=True,timeout=135,check=False)
    except subprocess.TimeoutExpired:
        return {"engine":"nmap","status":"timeout","services":[]}
    if result.returncode not in (0,1):
        return {"engine":"nmap","status":"failed","error":result.stderr[-1000:],"services":[]}
    services=[]
    try:
        root=ET.fromstring(result.stdout)
        for port in root.findall(".//port"):
            state=port.find("state")
            if state is None or state.get("state")!="open": continue
            service=port.find("service")
            services.append({"protocol":port.get("protocol"),"port":int(port.get("portid")),
                "name":service.get("name") if service is not None else "unknown",
                "product":service.get("product","") if service is not None else "",
                "version":service.get("version","") if service is not None else ""})
    except ET.ParseError:
        return {"engine":"nmap","status":"parse_error","services":[]}
    return {"engine":"nmap","status":"completed","target":host,"pinned_ip":ip,"services":services,
            "interpretation":"Observed services only; an open port is not by itself a vulnerability."}

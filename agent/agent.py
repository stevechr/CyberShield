#!/usr/bin/env python3
"""Cybersoft Shield Local Agent — opt-in metadata and file-integrity telemetry only."""
import argparse, hashlib, json, os, platform, socket, stat, sys, time
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError

VERSION="3.0.0"
def request_json(url, payload, token=None):
    data=json.dumps(payload).encode()
    headers={"Content-Type":"application/json"}
    if token: headers["Authorization"]="Bearer "+token
    req=Request(url,data=data,headers=headers,method="POST")
    with urlopen(req,timeout=20) as response:
        return json.loads(response.read(1024*1024).decode())

def enroll(args):
    result=request_json(args.api_base.rstrip("/")+"/agents/enroll",{
        "enrollment_code":args.code,"name":args.name,"platform":platform.platform()})
    config={"api_base":result["api_base"],"agent_id":result["agent_id"],"agent_token":result["agent_token"]}
    path=Path(args.config).expanduser()
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(config,indent=2),encoding="utf-8")
    try: os.chmod(path,0o600)
    except OSError: pass
    print(f"Agent enrolled: {result['agent_id']}")
    print(f"Credentials saved to {path}. Protect this file; revoke the agent if exposed.")

def file_inventory(paths, max_files=1000, max_bytes=32*1024*1024):
    rows=[]; total=0
    for base in paths:
        root=Path(base).expanduser()
        if not root.exists() or not root.is_dir(): continue
        for p in root.rglob("*"):
            if len(rows)>=max_files or p.is_symlink() or not p.is_file(): continue
            try:
                size=p.stat().st_size
                if size>max_bytes or total+size>max_bytes: continue
                h=hashlib.sha256()
                with p.open("rb") as f:
                    for block in iter(lambda:f.read(1024*1024),b""): h.update(block)
                total+=size
                rows.append({"path":str(p),"size":size,"sha256":h.hexdigest()})
            except (OSError,PermissionError): continue
    return rows

def heartbeat(args):
    config=json.loads(Path(args.config).expanduser().read_text(encoding="utf-8"))
    payload={"hostname":socket.gethostname(),"platform":platform.platform(),"agent_version":VERSION,
        "inventory":{"python":sys.version.split()[0],"file_hashes":file_inventory(args.watch_dir)}}
    result=request_json(config["api_base"].rstrip("/")+"/agents/heartbeat",payload,config["agent_token"])
    print(json.dumps(result))

def main():
    parser=argparse.ArgumentParser(description="Cybersoft Shield opt-in local agent")
    sub=parser.add_subparsers(required=True)
    e=sub.add_parser("enroll"); e.add_argument("--api-base",required=True); e.add_argument("--code",required=True)
    e.add_argument("--name",default=socket.gethostname()); e.add_argument("--config",default="~/.cybersoft-shield/agent.json")
    e.set_defaults(func=enroll)
    h=sub.add_parser("heartbeat"); h.add_argument("--config",default="~/.cybersoft-shield/agent.json")
    h.add_argument("--watch-dir",action="append",default=[]); h.set_defaults(func=heartbeat)
    args=parser.parse_args(); args.func(args)
if __name__=="__main__": main()

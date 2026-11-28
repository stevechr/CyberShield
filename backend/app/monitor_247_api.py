"""
24/7 Website Monitoring Service — Up/Down, Content Change & Defacement Detection + Email Alerts.
"""
import hashlib
import re
import socket
import ssl
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import text
from app.config import settings
from app.database import SessionLocal
from app.notification_service import send_email
from app.scanner import UnsafeTarget, extract_hostname_from_target, extract_site_info, resolve_public

router = APIRouter(prefix="/api/monitor-247", tags=["monitor-247"])

_DEFACEMENT_MARKERS = [
    "hacked by",
    "defaced by",
    "owned by",
    "pwned by",
    "greetz to",
    "cyber army",
    "eval(atob(",
]


MONITOR_PLANS = {
    "monitor-1m": {"slug": "monitor-1m", "name": "1 Month", "days": 30, "amount_minor": 1900, "currency": "USD", "badge": "STARTER", "note": "30 days of 24/7 monitoring"},
    "monitor-6m": {"slug": "monitor-6m", "name": "6 Months", "days": 180, "amount_minor": 9900, "currency": "USD", "badge": "POPULAR · SAVE 13%", "note": "180 days of 24/7 monitoring"},
    "monitor-1y": {"slug": "monitor-1y", "name": "1 Year", "days": 365, "amount_minor": 17900, "currency": "USD", "badge": "BEST VALUE · SAVE 21%", "note": "365 days of 24/7 monitoring"},
}


class MonitorCreateIn(BaseModel):
    url: str = Field(min_length=4, max_length=500)
    email: str = Field(min_length=5, max_length=320)
    plan_slug: str = Field(default="monitor-1m", pattern="^(monitor-1m|monitor-6m|monitor-1y)$")
    interval_minutes: int = Field(default=5, ge=1, le=1440)
    confirmed_authorised: bool = Field(default=False)


def _mask_email(email: str) -> str:
    if "@" not in email:
        return "***"
    local, dom = email.split("@", 1)
    return (local[:2] + "***@" + dom) if len(local) > 2 else ("*@" + dom)


def _normalize_body_hash(body: str) -> str:
    """Hash visible/structural page content while ignoring volatile whitespace."""
    cleaned = re.sub(r"\s+", " ", (body or "")).strip()
    return hashlib.sha256(cleaned.encode("utf-8", "replace")).hexdigest()


def _detect_defacement(body: str, title: str | None) -> list[str]:
    blob = f"{title or ''} {body or ''}".lower()
    return [m for m in _DEFACEMENT_MARKERS if m in blob]


def _fetch_site_snapshot(host: str) -> dict:
    """Resolve public IP and fetch bounded HTTP/HTTPS response for uptime & integrity check."""
    started = time.monotonic()
    addresses = resolve_public(host)
    ip = addresses[0]
    last_err = None
    for port in (443, 80):
        raw = None
        try:
            raw = socket.create_connection((ip, port), timeout=min(settings.scan_connect_timeout, 5))
            raw.settimeout(min(settings.scan_total_timeout, 8))
            sock = raw
            if port == 443:
                ctx = ssl.create_default_context()
                sock = ctx.wrap_socket(raw, server_hostname=host)
            req = (
                f"GET / HTTP/1.1\r\nHost: {host}\r\n"
                f"User-Agent: CybersoftShield-Monitor247/1.0\r\n"
                f"Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
            ).encode("ascii")
            sock.sendall(req)
            data = b""
            while len(data) < settings.scan_max_response_bytes:
                chunk = sock.recv(min(4096, settings.scan_max_response_bytes - len(data)))
                if not chunk:
                    break
                data += chunk
            raw_head, _, raw_body = data.partition(b"\r\n\r\n")
            lines = raw_head.decode("iso-8859-1", "replace").split("\r\n")
            code = int(lines[0].split()[1]) if lines and len(lines[0].split()) > 1 and lines[0].split()[1].isdigit() else None
            body = raw_body.decode("utf-8", "replace")
            info = extract_site_info(body)
            return {
                "reachable": code is not None and code < 500,
                "status_code": code,
                "latency_ms": int((time.monotonic() - started) * 1000),
                "body_hash": _normalize_body_hash(body),
                "title": info.get("title"),
                "defacement_hits": _detect_defacement(body, info.get("title")),
                "error": None,
            }
        except Exception as exc:
            last_err = type(exc).__name__
        finally:
            if raw is not None:
                try:
                    raw.close()
                except Exception:
                    pass
    return {
        "reachable": False,
        "status_code": None,
        "latency_ms": int((time.monotonic() - started) * 1000),
        "body_hash": None,
        "title": None,
        "defacement_hits": [],
        "error": last_err or "ConnectionFailed",
    }


def _send_monitor_alert(email: str, host: str, status: str, details: str) -> bool:
    subject = f"[Cybersoft Shield 24/7] {status.upper()} alert for {host}"
    body = (
        f"Website: {host}\n"
        f"Status: {status.upper()}\n"
        f"Details: {details}\n"
        f"Checked at: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}\n"
    )
    try:
        res = send_email(email, subject, body)
        return bool(res.get("sent"))
    except Exception:
        return False


def run_single_monitor_check(monitor_id: str) -> dict:
    """Execute an immediate Up/Down + content-change/defacement check for one monitor."""
    db = SessionLocal()
    try:
        row = db.execute(
            text(
                "SELECT id, hostname, target_url, email, last_status, baseline_hash, baseline_title "
                "FROM website_monitors WHERE id=:id"
            ),
            {"id": monitor_id},
        ).fetchone()
        if not row:
            raise HTTPException(404, "Monitor not found.")
        _, host, target_url, email, prev_status, base_hash, base_title = row
        snap = _fetch_site_snapshot(host)
        now = datetime.now(timezone.utc)

        changed = False
        suspicious = bool(snap["defacement_hits"])
        if not snap["reachable"]:
            new_status = "down"
            details = f"Site unreachable or HTTP 5xx ({snap['error'] or snap['status_code']})."
        elif suspicious:
            new_status = "defaced"
            changed = True
            details = f"Possible defacement/hacked indicators detected: {', '.join(snap['defacement_hits'][:3])}"
        elif base_hash and snap["body_hash"] and snap["body_hash"] != base_hash:
            new_status = "changed"
            changed = True
            details = f"Page content hash changed from baseline (HTTP {snap['status_code']})."
        else:
            new_status = "up"
            details = f"HTTP {snap['status_code']} OK ({snap['latency_ms']} ms)."

        should_email = (
            new_status in ("down", "defaced", "changed")
            or (prev_status in ("down", "defaced", "changed") and new_status == "up")
        )
        email_sent = _send_monitor_alert(email, host, new_status, details) if should_email else False

        new_base_hash = base_hash or snap["body_hash"]
        new_base_title = base_title or snap["title"]
        db.execute(
            text(
                "UPDATE website_monitors SET last_status=:st, last_status_code=:code, "
                "baseline_hash=:bh, baseline_title=:bt, last_hash=:lh, "
                "last_alert_reason=:det, last_checked_at=:ts WHERE id=:id"
            ),
            {
                "st": new_status,
                "code": snap["status_code"],
                "bh": new_base_hash,
                "bt": new_base_title,
                "lh": snap["body_hash"],
                "det": details[:240],
                "ts": now,
                "id": monitor_id,
            },
        )
        ev_id = str(uuid.uuid4())
        db.execute(
            text(
                "INSERT INTO website_monitor_events "
                "(id, monitor_id, status, status_code, latency_ms, changed, suspicious, details, email_sent, checked_at) "
                "VALUES (:id, :mid, :st, :code, :lat, :chg, :susp, :det, :es, :ts)"
            ),
            {
                "id": ev_id,
                "mid": monitor_id,
                "st": new_status,
                "code": snap["status_code"],
                "lat": snap["latency_ms"],
                "chg": changed,
                "susp": suspicious,
                "det": details[:500],
                "es": email_sent,
                "ts": now,
            },
        )
        db.commit()
        return {
            "monitor_id": monitor_id,
            "hostname": host,
            "status": new_status,
            "status_code": snap["status_code"],
            "latency_ms": snap["latency_ms"],
            "changed": changed,
            "suspicious": suspicious,
            "details": details,
            "email_alert_triggered": should_email,
            "email_sent": email_sent,
            "checked_at": now.isoformat(),
        }
    finally:
        db.close()


@router.get("/plans")
def list_monitor_plans():
    """Return 24/7 monitoring pricing plans (1 month, 6 months, 1 year)."""
    return list(MONITOR_PLANS.values())


@router.post("", status_code=201)
def create_monitor(payload: MonitorCreateIn):
    """Register a website for 24/7 monitoring with a selected plan and capture its initial baseline."""
    if settings.app_env == "production":
        raise HTTPException(402, "Verified payment gateway transaction is required in production.")
    if not payload.confirmed_authorised:
        raise HTTPException(400, "Confirm you are authorised to monitor this website.")
    if "@" not in payload.email or "." not in payload.email.split("@")[-1]:
        raise HTTPException(422, "Enter a valid alert email address.")
    plan = MONITOR_PLANS.get(payload.plan_slug)
    if not plan:
        raise HTTPException(404, "Selected monitoring plan not found.")
    try:
        host = extract_hostname_from_target(payload.url)
        resolve_public(host)
    except UnsafeTarget as exc:
        raise HTTPException(422, str(exc))

    mid = str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(days=plan["days"])
    db = SessionLocal()
    try:
        db.execute(
            text(
                "INSERT INTO website_monitors "
                "(id, hostname, target_url, email, plan_slug, amount_minor, currency, expires_at, interval_minutes, enabled, last_status, created_at) "
                "VALUES (:id, :host, :url, :email, :ps, :amt, :cur, :exp, :iv, 1, 'pending', :ts)"
            ),
            {
                "id": mid,
                "host": host,
                "url": payload.url.strip(),
                "email": payload.email.strip().lower(),
                "ps": plan["slug"],
                "amt": plan["amount_minor"],
                "cur": plan["currency"],
                "exp": expires_at,
                "iv": payload.interval_minutes,
                "ts": now,
            },
        )
        db.commit()
    finally:
        db.close()

    check_res = run_single_monitor_check(mid)
    return {
        "id": mid,
        "hostname": host,
        "plan_slug": plan["slug"],
        "plan_name": plan["name"],
        "amount_minor": plan["amount_minor"],
        "currency": plan["currency"],
        "expires_at": expires_at.isoformat(),
        "interval_minutes": payload.interval_minutes,
        "initial_check": check_res,
    }


@router.get("")
def list_monitors(email: str = ""):
    """List active 24/7 monitors (optionally filtered by email; emails are masked in public list)."""
    db = SessionLocal()
    try:
        if email.strip():
            rows = db.execute(
                text(
                    "SELECT id, hostname, target_url, email, interval_minutes, enabled, last_status, "
                    "last_status_code, last_alert_reason, last_checked_at, created_at, plan_slug, expires_at "
                    "FROM website_monitors WHERE email=:em ORDER BY created_at DESC LIMIT 30"
                ),
                {"em": email.strip().lower()},
            ).fetchall()
        else:
            rows = db.execute(
                text(
                    "SELECT id, hostname, target_url, email, interval_minutes, enabled, last_status, "
                    "last_status_code, last_alert_reason, last_checked_at, created_at, plan_slug, expires_at "
                    "FROM website_monitors ORDER BY created_at DESC LIMIT 30"
                )
            ).fetchall()
        return [
            {
                "id": r[0],
                "hostname": r[1],
                "target_url": r[2],
                "email_masked": _mask_email(r[3]),
                "interval_minutes": r[4],
                "enabled": bool(r[5]),
                "last_status": r[6],
                "last_status_code": r[7],
                "last_alert_reason": r[8],
                "last_checked_at": r[9].isoformat() if hasattr(r[9], "isoformat") else r[9],
                "created_at": r[10].isoformat() if hasattr(r[10], "isoformat") else r[10],
                "plan_slug": r[11],
                "plan_name": MONITOR_PLANS.get(r[11], {}).get("name", r[11]),
                "expires_at": r[12].isoformat() if hasattr(r[12], "isoformat") else r[12],
            }
            for r in rows
        ]
    finally:
        db.close()


@router.post("/{monitor_id}/check")
def check_now(monitor_id: str):
    return run_single_monitor_check(monitor_id)


@router.post("/{monitor_id}/reset-baseline")
def reset_baseline(monitor_id: str):
    """Accept the current live page as the new legitimate baseline."""
    db = SessionLocal()
    try:
        row = db.execute(
            text("SELECT hostname FROM website_monitors WHERE id=:id"),
            {"id": monitor_id},
        ).fetchone()
        if not row:
            raise HTTPException(404, "Monitor not found.")
        snap = _fetch_site_snapshot(row[0])
        if not snap["reachable"] or not snap["body_hash"]:
            raise HTTPException(502, "Cannot capture baseline while site is unreachable.")
        now = datetime.now(timezone.utc)
        db.execute(
            text(
                "UPDATE website_monitors SET baseline_hash=:bh, baseline_title=:bt, "
                "last_hash=:bh, last_status='up', last_alert_reason='Baseline updated', last_checked_at=:ts WHERE id=:id"
            ),
            {"bh": snap["body_hash"], "bt": snap["title"], "ts": now, "id": monitor_id},
        )
        db.commit()
        return {"ok": True, "baseline_hash": snap["body_hash"]}
    finally:
        db.close()


@router.get("/{monitor_id}/events")
def monitor_events(monitor_id: str):
    db = SessionLocal()
    try:
        rows = db.execute(
            text(
                "SELECT id, status, status_code, latency_ms, changed, suspicious, details, email_sent, checked_at "
                "FROM website_monitor_events WHERE monitor_id=:mid ORDER BY checked_at DESC LIMIT 25"
            ),
            {"mid": monitor_id},
        ).fetchall()
        return [
            {
                "id": r[0],
                "status": r[1],
                "status_code": r[2],
                "latency_ms": r[3],
                "changed": bool(r[4]),
                "suspicious": bool(r[5]),
                "details": r[6],
                "email_sent": bool(r[7]),
                "checked_at": r[8].isoformat() if hasattr(r[8], "isoformat") else r[8],
            }
            for r in rows
        ]
    finally:
        db.close()


@router.delete("/{monitor_id}")
def delete_monitor(monitor_id: str):
    db = SessionLocal()
    try:
        res = db.execute(text("DELETE FROM website_monitors WHERE id=:id"), {"id": monitor_id})
        db.commit()
        if res.rowcount == 0:
            raise HTTPException(404, "Monitor not found.")
        return {"deleted": True}
    finally:
        db.close()


_BG_STARTED = False


def start_monitor_background_loop():
    """Run a lightweight 24/7 background polling loop inside the app process."""
    global _BG_STARTED
    if _BG_STARTED:
        return
    _BG_STARTED = True

    def _loop():
        while True:
            time.sleep(60)
            db = SessionLocal()
            due_ids = []
            try:
                now = datetime.now(timezone.utc)
                rows = db.execute(
                    text("SELECT id, interval_minutes, last_checked_at FROM website_monitors WHERE enabled=1")
                ).fetchall()
                for mid, iv, last_at in rows:
                    if last_at is None:
                        due_ids.append(mid)
                    else:
                        dt = datetime.fromisoformat(last_at) if isinstance(last_at, str) else last_at
                        if dt.tzinfo is None:
                            dt = dt.replace(tzinfo=timezone.utc)
                        if now - dt >= timedelta(minutes=iv or 5):
                            due_ids.append(mid)
            except Exception:
                pass
            finally:
                db.close()
            for mid in due_ids:
                try:
                    run_single_monitor_check(mid)
                except Exception:
                    pass

    t = threading.Thread(target=_loop, daemon=True, name="monitor-247-loop")
    t.start()

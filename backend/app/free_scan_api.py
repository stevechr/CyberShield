"""
Free VA Scan API — public, no login or monthly quota required.

Rules:
  • No authentication or credit card required — anyone can use it.
  • Scope: web-only baseline (HTTP HEAD + TLS certificate + security-header audit).
    Network / Nmap scans are NOT available on the free tier.
  • Target must be a fully-qualified, publicly-reachable hostname.
  • Caller must set confirmed_authorised=true (self-declaration of authorisation).
  • Results are stored and returned immediately (synchronous, no Celery).
"""
import json
import time
import uuid
from collections import defaultdict, deque
from datetime import datetime, timezone
from threading import Lock
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import text
from app.config import settings
from app.database import SessionLocal
from app.enterprise_models import Plan
from app.scanner import extract_hostname_from_target, UnsafeTarget, run_safe_assessment
from app.va_deep import run_deep_va

router = APIRouter(prefix="/api/free-scan", tags=["free-va-scan"])
pay_router = APIRouter(prefix="/api/pay-scan", tags=["pay-per-scan"])

_RATE_LOCK = Lock()
_RATE_BUCKETS: dict[str, deque[float]] = defaultdict(deque)


def _enforce_rate_limit(ip: str, limit: int = 15, window_sec: int = 60) -> None:
    """Sliding-window per-IP rate limit to prevent outbound scan abuse."""
    now = time.monotonic()
    with _RATE_LOCK:
        bucket = _RATE_BUCKETS[ip]
        while bucket and now - bucket[0] > window_sec:
            bucket.popleft()
        if len(bucket) >= limit:
            raise HTTPException(429, "Too many scan requests. Please wait a minute and try again.")
        bucket.append(now)


class FreeScanIn(BaseModel):
    hostname: str = Field(min_length=4, max_length=500)
    confirmed_authorised: bool = Field(default=False)


class PayScanIn(BaseModel):
    tier: str = Field(pattern="^(basic-scan|standard-scan|advanced-scan)$")
    hostname: str = Field(min_length=4, max_length=500)
    email: str = Field(min_length=3, max_length=320)
    confirmed_authorised: bool = Field(default=False)


def _month_key(dt: datetime) -> str:
    return dt.strftime("%Y-%m")


def _client_ip(request: Request) -> str:
    """Best-effort real IP, capped to 45 chars for the DB column."""
    xff = request.headers.get("x-forwarded-for", "")
    ip = xff.split(",")[0].strip() if xff else request.client.host
    return (ip or "unknown")[:45]


@router.get("/status")
def free_scan_status():
    """Return free-scan availability and scope."""
    return {
        "available": True,
        "unlimited": True,
        "scope": "Web-only baseline: HTTP/HTTPS availability, TLS certificate, security headers. Network (Nmap) scans require a paid plan.",
    }


def _sort_findings(result: dict) -> dict:
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings = result.get("findings") or []
    result["findings"] = sorted(findings, key=lambda f: order.get((f.get("severity") or "").lower(), 99))
    return result


@router.post("")
def run_free_scan(payload: FreeScanIn, request: Request):
    """
    Run a free web-baseline vulnerability assessment. No login or credit card required.
    """
    if not payload.confirmed_authorised:
        raise HTTPException(
            400,
            "You must confirm you are authorised to test this hostname "
            "(set confirmed_authorised=true).",
        )

    try:
        host = extract_hostname_from_target(payload.hostname)
    except UnsafeTarget as exc:
        raise HTTPException(422, str(exc))

    ip = _client_ip(request)
    _enforce_rate_limit(ip)

    try:
        result = _sort_findings(run_safe_assessment(host))
    except UnsafeTarget as exc:
        raise HTTPException(422, str(exc))
    except Exception as exc:
        raise HTTPException(502, f"Assessment failed ({type(exc).__name__}).")

    now = datetime.now(timezone.utc)
    record_id = str(uuid.uuid4())
    db = SessionLocal()
    try:
        db.execute(
            text(
                "INSERT INTO free_va_scan_usage (id, org_id, hostname, month_key, scanned_at, result) "
                "VALUES (:id, :ip, :host, :mk, :ts, :result)"
            ),
            {
                "id": record_id,
                "ip": ip,
                "host": host,
                "mk": _month_key(now),
                "ts": now,
                "result": json.dumps(result),
            },
        )
        db.commit()
    finally:
        db.close()

    return {
        "scan_id": record_id,
        "hostname": host,
        "scope": "web_baseline_only",
        "result": result,
    }


@pay_router.post("")
def run_pay_scan(payload: PayScanIn, request: Request):
    """Pay-per-scan endpoint (Basic, Standard, Advanced) — no login required."""
    if settings.app_env == "production":
        raise HTTPException(402, "Verified payment gateway transaction is required in production.")
    if not payload.confirmed_authorised:
        raise HTTPException(400, "You must confirm you are authorised to test this hostname.")
    try:
        host = extract_hostname_from_target(payload.hostname)
    except UnsafeTarget as exc:
        raise HTTPException(422, str(exc))

    ip = _client_ip(request)
    _enforce_rate_limit(ip)

    db = SessionLocal()
    try:
        plan = db.query(Plan).filter(Plan.slug == payload.tier, Plan.active.is_(True)).first()
        if not plan:
            raise HTTPException(404, "Selected scan tier is not available.")
        tier_name, amount_minor, currency = plan.name, plan.amount_minor, plan.currency
    finally:
        db.close()

    try:
        result = run_safe_assessment(host)
        result = _sort_findings(run_deep_va(host, payload.tier, result))
    except UnsafeTarget as exc:
        raise HTTPException(422, str(exc))
    except Exception as exc:
        raise HTTPException(502, f"Assessment failed ({type(exc).__name__}).")

    now = datetime.now(timezone.utc)
    order_id = "PS-" + uuid.uuid4().hex[:10].upper()
    record_id = str(uuid.uuid4())
    db = SessionLocal()
    try:
        db.execute(
            text(
                "INSERT INTO free_va_scan_usage (id, org_id, hostname, month_key, scanned_at, result) "
                "VALUES (:id, :ip, :host, :mk, :ts, :result)"
            ),
            {"id": record_id, "ip": ip, "host": host, "mk": _month_key(now), "ts": now, "result": json.dumps(result)},
        )
        db.commit()
    finally:
        db.close()

    return {
        "order_id": order_id,
        "scan_id": record_id,
        "tier": payload.tier,
        "tier_name": tier_name,
        "amount_minor": amount_minor,
        "currency": currency,
        "payment_status": "paid",
        "hostname": host,
        "result": result,
    }

import logging, time, uuid
from fastapi import FastAPI,Request,HTTPException
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text
from app.config import settings
from app.database import engine
from app.api import router
from app import enterprise_models
from app.billing_api import router as billing_router
from app.public_api import router as public_router
from app.support_api import router as support_router
from app.soc_api import router as soc_router
from app.monitoring_api import router as monitoring_router
from app.easm_api import router as easm_router
from app.intel_api import router as intel_router
from app.ai_api import router as ai_router
from app.malware_api import router as malware_router
from app.agents_api import router as agents_router
from app.reports_api import router as reports_router
from app.compliance_api import router as compliance_router
from app.admin_api import router as admin_router
from app.team_api import router as team_router
from app.system_api import router as system_router
from app.free_scan_api import router as free_scan_router, pay_router as pay_scan_router
from app.monitor_247_api import router as monitor_247_router, start_monitor_background_loop
from app.tools_api import router as tools_router
from app.desktop_api import router as desktop_router
from app.security import check_csrf

app=FastAPI(title="Cybersoft Shield",version="3.0.0-zero-touch",
  description="Integrated cybersecurity SaaS suite for authorized assessment and security operations.",
  docs_url="/api/docs" if settings.app_env!="production" else None,redoc_url=None)
app.add_middleware(TrustedHostMiddleware,allowed_hosts=list(settings.allowed_host_set))
app.add_middleware(CORSMiddleware,allow_origins=[settings.frontend_origin],allow_credentials=True,
  allow_methods=["GET","POST","PUT","PATCH","DELETE"],
  allow_headers=["Content-Type","X-CSRF-Token","X-Organization-ID","Authorization"])

@app.middleware("http")
async def security_headers(request:Request,call_next):
    request_id=request.headers.get("x-request-id","")
    if not request_id or len(request_id)>80 or not all(c.isalnum() or c in "-_" for c in request_id):
        request_id=uuid.uuid4().hex
    request.state.request_id=request_id
    content_length=request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length)>settings.max_request_body_bytes:
                return JSONResponse(status_code=413,content={"detail":"Request body too large.","request_id":request_id})
        except ValueError:
            return JSONResponse(status_code=400,content={"detail":"Invalid Content-Length.","request_id":request_id})
    try: check_csrf(request)
    except HTTPException as exc:
        return JSONResponse(status_code=exc.status_code,content={"detail":exc.detail,"request_id":request_id})
    started=time.monotonic()
    response=await call_next(request)
    response.headers["X-Request-ID"]=request_id
    response.headers["X-Content-Type-Options"]="nosniff"
    response.headers["X-Frame-Options"]="DENY"
    response.headers["Referrer-Policy"]="strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"]="camera=(), microphone=(), geolocation=(), payment=(), usb=()"
    response.headers["Cross-Origin-Opener-Policy"]="same-origin"
    response.headers["Cross-Origin-Resource-Policy"]="same-origin"
    response.headers["X-Permitted-Cross-Domain-Policies"]="none"
    response.headers["Content-Security-Policy"]="default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    response.headers["Cache-Control"]="no-store" if request.url.path.startswith("/api/") else "no-cache"
    if settings.cookie_secure:
        response.headers["Strict-Transport-Security"]="max-age=63072000; includeSubDomains; preload"
    logging.getLogger("cybersoft.access").info("request_complete",extra={
        "request_id":request_id,"method":request.method,"path":request.url.path,
        "status_code":response.status_code,"duration_ms":round((time.monotonic()-started)*1000,2)})
    return response

@app.get("/health/live")
def live(): return {"status":"alive"}
@app.get("/health/ready")
def ready():
    try:
        with engine.connect() as conn: conn.execute(text("SELECT 1"))
        import redis
        client=redis.Redis.from_url(settings.redis_url,socket_connect_timeout=2,socket_timeout=2)
        client.ping()
        return {"status":"ready","database":"connected","redis":"connected"}
    except Exception:
        return JSONResponse(status_code=503,content={"status":"not_ready","database":"or_dependency_unavailable"})
app.include_router(router)
for api_router in [public_router,billing_router,support_router,soc_router,monitoring_router,
    easm_router,intel_router,ai_router,malware_router,agents_router,reports_router,
    compliance_router,admin_router,team_router,system_router,free_scan_router,pay_scan_router,monitor_247_router,tools_router,desktop_router]:
    app.include_router(api_router)

@app.on_event("startup")
def validate_production_secrets():
    if settings.app_env=="production":
        if len(settings.jwt_secret)<32 or settings.jwt_secret=="CHANGE_ME_BEFORE_DEPLOYMENT" or "REPLACE" in settings.jwt_secret:
            raise RuntimeError("Production requires a unique JWT_SECRET of at least 32 characters.")
        if len(settings.postgres_password)<20 or "change-this" in settings.postgres_password.lower() or "replace" in settings.postgres_password.lower():
            raise RuntimeError("Production requires a unique POSTGRES_PASSWORD of at least 20 characters.")
        if not settings.database_url.startswith("postgresql"):
            raise RuntimeError("Production requires PostgreSQL.")
        if not settings.cookie_secure:
            raise RuntimeError("Production requires COOKIE_SECURE=true behind HTTPS.")
        if not settings.frontend_origin.startswith("https://") or not settings.public_base_url.startswith("https://"):
            raise RuntimeError("Production FRONTEND_ORIGIN and PUBLIC_BASE_URL must use HTTPS.")
        if not settings.platform_admin_emails.strip():
            raise RuntimeError("Set PLATFORM_ADMIN_EMAILS before production deployment.")
        if not settings.allowed_host_set or "localhost" in settings.allowed_host_set or "*" in settings.allowed_host_set:
            raise RuntimeError("Production ALLOWED_HOSTS must contain only the real public hostnames.")
        if settings.jwt_algorithm!="HS256":
            raise RuntimeError("Only HS256 is currently supported by the configured JWT key management.")
        from urllib.parse import urlparse
        redis_url=urlparse(settings.redis_url)
        if not redis_url.password:
            raise RuntimeError("Production Redis must require authentication.")
        if settings.access_token_minutes>30 or settings.access_token_minutes<5:
            raise RuntimeError("Production access-token lifetime must be between 5 and 30 minutes.")
        if not (settings.smtp_host and settings.smtp_from and settings.smtp_username and settings.smtp_password):
            raise RuntimeError("Production requires SMTP configuration for account verification.")
        if not settings.mfa_encryption_key:
            raise RuntimeError("Production requires MFA_ENCRYPTION_KEY for administrator MFA.")
        try:
            from cryptography.fernet import Fernet
            Fernet(settings.mfa_encryption_key.encode())
        except Exception:
            raise RuntimeError("MFA_ENCRYPTION_KEY must be a valid Fernet key.")

@app.on_event("startup")
def seed_enterprise_plans():
    from app.database import SessionLocal
    from app.billing_api import seed_plans
    db=SessionLocal()
    try: seed_plans(db)
    finally: db.close()
    start_monitor_background_loop()

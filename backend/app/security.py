import base64, hashlib, hmac, os, secrets
from datetime import datetime, timedelta, timezone
import jwt
from fastapi import HTTPException, Request
from app.config import settings

def hash_password(password: str) -> str:
    if len(password) < 12: raise ValueError("Password must be at least 12 characters.")
    salt = os.urandom(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return "scrypt$" + base64.urlsafe_b64encode(salt).decode() + "$" + base64.urlsafe_b64encode(digest).decode()

def verify_password(password: str, encoded: str) -> bool:
    try:
        alg, salt64, digest64 = encoded.split("$", 2)
        if alg != "scrypt": return False
        salt = base64.urlsafe_b64decode(salt64.encode())
        expected = base64.urlsafe_b64decode(digest64.encode())
        actual = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=len(expected))
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False

def create_token(user_id: str) -> str:
    now = datetime.now(timezone.utc)
    return jwt.encode({"sub": user_id, "iat": now,
        "exp": now + timedelta(minutes=settings.access_token_minutes)},
        settings.jwt_secret, algorithm=settings.jwt_algorithm)

def decode_token(token: str) -> str:
    try:
        return str(jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])["sub"])
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Authentication required.")

def set_cookies(response, user_id):
    response.set_cookie("cs_access", create_token(user_id), httponly=True,
        secure=settings.cookie_secure, samesite=settings.cookie_samesite,
        max_age=settings.access_token_minutes*60, path="/")
    response.set_cookie("cs_csrf", secrets.token_urlsafe(24), httponly=False,
        secure=settings.cookie_secure, samesite=settings.cookie_samesite,
        max_age=settings.access_token_minutes*60, path="/")

def clear_cookies(response):
    response.delete_cookie("cs_access", path="/")
    response.delete_cookie("cs_csrf", path="/")
    response.delete_cookie("cs_mfa", path="/")
    response.delete_cookie("cs_mfa", path="/")

def user_id_from_request(request: Request) -> str:
    token = request.cookies.get("cs_access")
    if not token:
        auth = request.headers.get("authorization", "")
        if auth.lower().startswith("bearer "): token = auth[7:]
    if not token: raise HTTPException(status_code=401, detail="Authentication required.")
    return decode_token(token)

def check_csrf(request: Request):
    csrf_exempt={"/api/auth/login","/api/auth/register","/api/auth/resend-verification",
        "/api/public/leads","/api/billing/webhooks/payhere","/api/agents/enroll","/api/agents/heartbeat",
        "/api/free-scan","/api/pay-scan","/api/admin/bootstrap"}
    if request.method in {"POST","PUT","PATCH","DELETE"} and request.url.path not in csrf_exempt and not request.url.path.startswith("/api/monitor-247") and not request.url.path.startswith("/api/tools") and not request.url.path.startswith("/api/desktop"):
        origin = request.headers.get("origin")
        host_hdr = request.headers.get("host", "")
        same_origin = f"{request.url.scheme}://{host_hdr}" if host_hdr else ""
        allowed_origins = {settings.frontend_origin.rstrip("/")}
        if same_origin:
            allowed_origins.add(same_origin.rstrip("/"))
        if origin and origin.rstrip("/") not in allowed_origins:
            raise HTTPException(status_code=403, detail="Origin not allowed.")
        c, h = request.cookies.get("cs_csrf"), request.headers.get("x-csrf-token")
        if not c or not h or not hmac.compare_digest(c, h):
            raise HTTPException(status_code=403, detail="CSRF validation failed.")

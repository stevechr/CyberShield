import secrets, hashlib
from datetime import datetime,timedelta,timezone
from fastapi import APIRouter,Depends,HTTPException,Request,Response
from sqlalchemy.orm import Session
from sqlalchemy import func
import dns.resolver
from app.database import get_db
from app.models import User,Organization,Membership,Asset,AuthorizationGrant,ScanJob,Finding,AuditEvent
from app.schemas import RegisterIn,LoginIn,AssetIn,ScanCreateIn,EmailOnlyIn
from app.security import hash_password,verify_password,set_cookies,clear_cookies,user_id_from_request
from app.scanner import normalize_hostname,UnsafeTarget
from app.config import settings
from app.audit import record_audit
import pyotp
from cryptography.fernet import Fernet
import jwt

router=APIRouter(prefix="/api")
def get_user(request:Request,db:Session=Depends(get_db)):
    uid=user_id_from_request(request)
    user=db.query(User).filter(User.id==uid,User.is_active.is_(True)).first()
    if not user: raise HTTPException(401,"Account unavailable.")
    return user
def get_org(request:Request,user:User=Depends(get_user),db:Session=Depends(get_db)):
    q=db.query(Membership).filter(Membership.user_id==user.id)
    requested=request.headers.get("x-organization-id")
    if requested:
        q=q.filter(Membership.org_id==requested)
    rows=q.limit(2).all()
    if not rows: raise HTTPException(403,"No organization access.")
    if not requested and len(rows)>1:
        raise HTTPException(400,"Select an organization using the X-Organization-ID header.")
    return rows[0].org_id

def require_org_role(db:Session,user:User,org_id:str,allowed_roles:set[str]):
    membership=db.query(Membership).filter(Membership.org_id==org_id,
        Membership.user_id==user.id).first()
    if not membership or membership.role not in allowed_roles:
        raise HTTPException(403,"Your organization role cannot perform this operation.")
    return membership

@router.post("/auth/register",status_code=201)
def register(payload:RegisterIn,response:Response,db:Session=Depends(get_db)):
    email=payload.email.strip().lower()
    if db.query(User).filter(User.email==email).first(): raise HTTPException(409,"Account already exists.")
    try: pw=hash_password(payload.password)
    except ValueError as exc: raise HTTPException(422,str(exc))
    verify_token=secrets.token_urlsafe(32)
    user=User(email=email,password_hash=pw,email_verified=False,
        email_verification_token_hash=hashlib.sha256(verify_token.encode()).hexdigest(),
        email_verification_expires=datetime.now(timezone.utc)+timedelta(hours=24))
    org=Organization(name=payload.organization_name.strip())
    db.add_all([user,org]); db.flush()
    db.add(Membership(user_id=user.id,org_id=org.id,role="owner"))
    record_audit(db,org_id=org.id,actor_id=user.id,action="account.registered",resource_type="organization",resource_id=org.id)
    db.commit()
    from app.notification_service import send_email,smtp_status
    verify_url=settings.public_base_url.rstrip("/")+"/verify-email.html?token="+verify_token
    try:
        mail_result=send_email(user.email,"Verify your Cybersoft Shield account",
            "Verify your email address using this link (valid for 24 hours):\n"+verify_url)
    except Exception:
        mail_result={"sent":False,"reason":"smtp_delivery_failed"}
    result={"verification_required":True,"organization_id":org.id,
        "email_delivery":"sent" if mail_result.get("sent") else "not_configured"}
    if settings.app_env!="production" and not mail_result.get("sent"):
        result["development_verification_token"]=verify_token
    return result

@router.post("/auth/login")
def login(payload:LoginIn,response:Response,request:Request,db:Session=Depends(get_db)):
    from app.free_scan_api import _client_ip,_enforce_rate_limit
    _enforce_rate_limit(_client_ip(request),limit=12,window_sec=60)
    user=db.query(User).filter(User.email==payload.email.strip().lower()).first()
    if not user or not user.is_active or not verify_password(payload.password,user.password_hash):
        raise HTTPException(401,"Invalid email or password.")
    if not user.email_verified:
        raise HTTPException(403,"Email verification is required before sign-in.")
    if user.mfa_enabled:
        now=datetime.now(timezone.utc)
        challenge=jwt.encode({"sub":user.id,"purpose":"mfa","iat":now,
            "exp":now+timedelta(minutes=5)},settings.jwt_secret,algorithm=settings.jwt_algorithm)
        response.set_cookie("cs_mfa",challenge,httponly=True,secure=settings.cookie_secure,
            samesite=settings.cookie_samesite,max_age=300,path="/")
        response.set_cookie("cs_csrf",secrets.token_urlsafe(24),httponly=False,
            secure=settings.cookie_secure,samesite=settings.cookie_samesite,max_age=300,path="/")
        return {"mfa_required":True}
    set_cookies(response,user.id)
    return {"user":{"id":user.id,"email":user.email},"mfa_required":False}

@router.post("/auth/mfa/verify")
def verify_mfa(payload:dict,response:Response,request:Request,db:Session=Depends(get_db)):
    from app.free_scan_api import _client_ip,_enforce_rate_limit
    _enforce_rate_limit(_client_ip(request),limit=10,window_sec=60)
    token=request.cookies.get("cs_mfa")
    if not token: raise HTTPException(401,"MFA challenge expired.")
    try:
        claims=jwt.decode(token,settings.jwt_secret,algorithms=[settings.jwt_algorithm])
        if claims.get("purpose")!="mfa": raise ValueError("bad purpose")
        user=db.query(User).filter(User.id==claims["sub"],User.is_active.is_(True)).first()
    except Exception: user=None
    if not user or not user.mfa_secret_ciphertext: raise HTTPException(401,"MFA challenge invalid.")
    if not settings.mfa_encryption_key: raise HTTPException(503,"MFA encryption key is not configured.")
    try:
        secret=Fernet(settings.mfa_encryption_key.encode()).decrypt(user.mfa_secret_ciphertext.encode()).decode()
    except Exception: raise HTTPException(503,"MFA secret cannot be decrypted.")
    code=str(payload.get("code",""))
    if not pyotp.TOTP(secret).verify(code,valid_window=1): raise HTTPException(401,"Invalid MFA code.")
    set_cookies(response,user.id); response.delete_cookie("cs_mfa",path="/")
    return {"user":{"id":user.id,"email":user.email},"mfa_verified":True}

@router.post("/auth/mfa/setup")
def setup_mfa(user:User=Depends(get_user),db:Session=Depends(get_db)):
    if user.mfa_enabled: raise HTTPException(409,"MFA is already enabled. Disable it before rotating the secret.")
    if not settings.mfa_encryption_key: raise HTTPException(503,"Set MFA_ENCRYPTION_KEY before enabling MFA.")
    secret=pyotp.random_base32()
    user.mfa_secret_ciphertext=Fernet(settings.mfa_encryption_key.encode()).encrypt(secret.encode()).decode()
    db.commit()
    return {"secret":secret,"otpauth_uri":pyotp.TOTP(secret).provisioning_uri(name=user.email,issuer_name="Cybersoft Shield"),
        "notice":"Add this secret to an authenticator app, then confirm with /auth/mfa/enable. Keep the secret private."}

@router.post("/auth/mfa/enable")
def enable_mfa(payload:dict,user:User=Depends(get_user),db:Session=Depends(get_db)):
    if not user.mfa_secret_ciphertext or not settings.mfa_encryption_key: raise HTTPException(400,"Start MFA setup first.")
    secret=Fernet(settings.mfa_encryption_key.encode()).decrypt(user.mfa_secret_ciphertext.encode()).decode()
    if not pyotp.TOTP(secret).verify(str(payload.get("code","")),valid_window=1):
        raise HTTPException(400,"Invalid authenticator code.")
    user.mfa_enabled=True; db.commit()
    return {"mfa_enabled":True}

@router.post("/auth/mfa/disable")
def disable_mfa(payload:dict,user:User=Depends(get_user),db:Session=Depends(get_db)):
    if not user.mfa_enabled or not user.mfa_secret_ciphertext or not settings.mfa_encryption_key:
        raise HTTPException(400,"MFA is not enabled.")
    secret=Fernet(settings.mfa_encryption_key.encode()).decrypt(user.mfa_secret_ciphertext.encode()).decode()
    if not pyotp.TOTP(secret).verify(str(payload.get("code","")),valid_window=1):
        raise HTTPException(400,"Invalid authenticator code.")
    user.mfa_enabled=False; user.mfa_secret_ciphertext=None; db.commit()
    return {"mfa_enabled":False}

@router.get("/auth/verify-email")
def verify_email(token:str,db:Session=Depends(get_db)):
    digest=hashlib.sha256(token.encode()).hexdigest()
    user=db.query(User).filter(User.email_verification_token_hash==digest,
        User.email_verification_expires>datetime.now(timezone.utc)).first()
    if not user: raise HTTPException(400,"Verification link is invalid or expired.")
    user.email_verified=True; user.email_verification_token_hash=None; user.email_verification_expires=None
    db.commit()
    return {"verified":True,"message":"Email address verified. You can now sign in."}

@router.post("/auth/resend-verification")
def resend_verification(payload:EmailOnlyIn,db:Session=Depends(get_db)):
    user=db.query(User).filter(User.email==payload.email.strip().lower()).first()
    if not user: return {"ok":True,"message":"If the account exists, a verification email will be sent."}
    if user.email_verified: return {"ok":True,"message":"Account is already verified."}
    token=secrets.token_urlsafe(32)
    user.email_verification_token_hash=hashlib.sha256(token.encode()).hexdigest()
    user.email_verification_expires=datetime.now(timezone.utc)+timedelta(hours=24)
    db.commit()
    from app.notification_service import send_email
    link=settings.public_base_url.rstrip("/")+"/verify-email.html?token="+token
    try: sent=send_email(user.email,"Verify your Cybersoft Shield account","Verification link (24 hours):\n"+link)
    except Exception: sent={"sent":False,"reason":"smtp_delivery_failed"}
    result={"ok":True,"email_delivery":"sent" if sent.get("sent") else "not_configured"}
    if settings.app_env!="production" and not sent.get("sent"): result["development_verification_token"]=token
    return result

@router.post("/auth/logout")
def logout(response:Response):
    clear_cookies(response); return {"ok":True}

@router.get("/auth/me")
def me(user:User=Depends(get_user),org_id:str=Depends(get_org)):
    return {"user":{"id":user.id,"email":user.email,"email_verified":user.email_verified,
        "mfa_enabled":user.mfa_enabled},"organization_id":org_id}

@router.get("/dashboard")
def dashboard(db:Session=Depends(get_db),org_id:str=Depends(get_org)):
    count=lambda model,*filters: db.query(func.count(model.id)).filter(model.org_id==org_id,*filters).scalar() or 0
    recent=db.query(ScanJob).filter(ScanJob.org_id==org_id).order_by(ScanJob.created_at.desc()).limit(5).all()
    from app.enterprise_models import Incident,Subscription,Notification
    return {"assets":count(Asset),"verified_assets":count(Asset,Asset.status=="verified"),
      "scans":count(ScanJob),"open_findings":count(Finding,Finding.status=="open"),
      "critical_findings":count(Finding,Finding.status=="open",Finding.severity=="critical"),
      "open_incidents":db.query(func.count(Incident.id)).filter(Incident.org_id==org_id,
        Incident.status.in_(["open","investigating"])).scalar() or 0,
      "unread_notifications":db.query(func.count(Notification.id)).filter(Notification.org_id==org_id,
        Notification.read_at.is_(None)).scalar() or 0,
      "active_subscriptions":db.query(func.count(Subscription.id)).filter(Subscription.org_id==org_id,
        Subscription.status=="active").scalar() or 0,
      "recent_scans":[{"id":s.id,"asset_id":s.asset_id,"status":s.status,"profile":s.profile,
        "created_at":s.created_at,"finished_at":s.finished_at} for s in recent]}

@router.get("/assets")
def assets(db:Session=Depends(get_db),org_id:str=Depends(get_org)):
    rows=db.query(Asset).filter(Asset.org_id==org_id).order_by(Asset.created_at.desc()).all()
    return [{"id":a.id,"hostname":a.hostname,"status":a.status,
      "verification_token":a.verification_token if a.status!="verified" else None,"created_at":a.created_at} for a in rows]

@router.post("/assets",status_code=201)
def add_asset(payload:AssetIn,db:Session=Depends(get_db),user:User=Depends(get_user),org_id:str=Depends(get_org)):
    require_org_role(db,user,org_id,{"owner","admin"})
    try: host=normalize_hostname(payload.hostname)
    except UnsafeTarget as exc: raise HTTPException(422,str(exc))
    if db.query(Asset).filter(Asset.org_id==org_id,Asset.hostname==host).first():
        raise HTTPException(409,"Domain already registered.")
    token="cs-shield-verification="+secrets.token_urlsafe(28)
    asset=Asset(org_id=org_id,hostname=host,verification_token=token)
    db.add(asset); db.flush()
    record_audit(db,org_id=org_id,actor_id=user.id,action="asset.created",
      resource_type="asset",resource_id=asset.id,details={"hostname":host})
    db.commit()
    return {"id":asset.id,"hostname":host,"status":asset.status,
      "verification_record":{"type":"TXT","name":f"_cybersoft-shield.{host}","value":token}}

@router.post("/assets/{asset_id}/verify")
def verify_asset(asset_id:str,db:Session=Depends(get_db),user:User=Depends(get_user),org_id:str=Depends(get_org)):
    require_org_role(db,user,org_id,{"owner","admin"})
    asset=db.query(Asset).filter(Asset.id==asset_id,Asset.org_id==org_id).first()
    if not asset: raise HTTPException(404,"Asset not found.")
    now=datetime.now(timezone.utc)
    active_grant=db.query(AuthorizationGrant).filter(AuthorizationGrant.asset_id==asset.id,
        AuthorizationGrant.org_id==org_id,AuthorizationGrant.expires_at>now).order_by(
        AuthorizationGrant.expires_at.desc()).first()
    if asset.status=="verified" and active_grant:
        return {"status":"verified","hostname":asset.hostname,"grant_expires_at":active_grant.expires_at}
    name=f"_cybersoft-shield.{asset.hostname}"
    try:
        answers=dns.resolver.resolve(name,"TXT",lifetime=5)
        values=[b"".join(r.strings).decode("utf-8","replace") for r in answers]
    except Exception: values=[]
    if asset.verification_token not in values: raise HTTPException(400,f"DNS TXT proof not found at {name}.")
    asset.status="verified"; asset.verified_at=now
    grant=AuthorizationGrant(org_id=org_id,asset_id=asset.id,approved_by=user.id,
      scope=f"Exact hostname only: {asset.hostname}; safe_web_baseline",
      verified_at=now,expires_at=now+timedelta(days=settings.authorization_grant_days))
    db.add(grant)
    from app.enterprise_models import MonitoringConfig
    from app.entitlements import has_entitlement
    if has_entitlement(db,org_id,"monitoring"):
        cfg=db.query(MonitoringConfig).filter(MonitoringConfig.org_id==org_id,
            MonitoringConfig.asset_id==asset.id).first()
        if not cfg: db.add(MonitoringConfig(org_id=org_id,asset_id=asset.id,interval_minutes=15,enabled=True))
    record_audit(db,org_id=org_id,actor_id=user.id,action="asset.ownership_verified",
      resource_type="asset",resource_id=asset.id)
    db.commit()
    return {"status":"verified","hostname":asset.hostname,"grant_expires_at":grant.expires_at}

@router.post("/assets/{asset_id}/authorize-network")
def authorize_network_scan(asset_id:str,payload:dict,db:Session=Depends(get_db),
        user:User=Depends(get_user),org_id:str=Depends(get_org)):
    require_org_role(db,user,org_id,{"owner","admin"})
    if payload.get("confirm") is not True:
        raise HTTPException(400,"Explicit confirmation is required.")
    asset=db.query(Asset).filter(Asset.id==asset_id,Asset.org_id==org_id,Asset.status=="verified").first()
    if not asset: raise HTTPException(404,"Verified asset not found.")
    now=datetime.now(timezone.utc)
    grant=db.query(AuthorizationGrant).filter(AuthorizationGrant.asset_id==asset.id,
        AuthorizationGrant.org_id==org_id,AuthorizationGrant.expires_at>now).order_by(
        AuthorizationGrant.expires_at.desc()).first()
    if not grant: raise HTTPException(403,"Verify domain ownership first.")
    grant.scope=f"Exact hostname only: {asset.hostname}; profiles: safe_web_baseline,safe_network_baseline; TCP connect service inventory; no NSE scripts, no exploitation, no subdomain expansion."
    record_audit(db,org_id=org_id,actor_id=user.id,action="asset.network_scan_authorized",
        resource_type="asset",resource_id=asset.id,details={"profile":"safe_network_baseline"})
    db.commit()
    return {"ok":True,"scope":grant.scope,"expires_at":grant.expires_at}

@router.post("/assets/{asset_id}/scans",status_code=202)
def create_scan(asset_id:str,payload:ScanCreateIn,db:Session=Depends(get_db),user:User=Depends(get_user),org_id:str=Depends(get_org)):
    from app.worker import celery_app
    from app.entitlements import require_entitlement
    require_org_role(db,user,org_id,{"owner","admin","analyst"})
    if settings.billing_enforce_entitlements:
        require_entitlement(db,org_id,"vulnerability_assessment")
    asset=db.query(Asset).filter(Asset.id==asset_id,Asset.org_id==org_id).first()
    if not asset: raise HTTPException(404,"Asset not found.")
    if asset.status!="verified": raise HTTPException(403,"Verify domain ownership first.")
    grant=db.query(AuthorizationGrant).filter(AuthorizationGrant.asset_id==asset.id,
      AuthorizationGrant.org_id==org_id,AuthorizationGrant.expires_at>datetime.now(timezone.utc)).order_by(AuthorizationGrant.expires_at.desc()).first()
    if not grant: raise HTTPException(403,"Active authorization grant required.")
    if payload.profile not in (grant.scope or ""):
        raise HTTPException(403,"Selected scan profile is not included in the active authorization scope. Explicitly authorize the network profile first.")
    job=ScanJob(org_id=org_id,asset_id=asset.id,requested_by=user.id,status="queued",profile=payload.profile)
    db.add(job); db.flush()
    record_audit(db,org_id=org_id,actor_id=user.id,action="scan.queued",resource_type="scan",resource_id=job.id)
    db.commit()
    try: celery_app.send_task("app.worker.execute_scan",args=[job.id])
    except Exception:
        job.status="queue_error"; job.error="Queue unavailable; no scan executed."; db.commit()
        raise HTTPException(503,"Scan queue unavailable.")
    return {"id":job.id,"status":"queued"}

@router.get("/scans")
def scans(db:Session=Depends(get_db),org_id:str=Depends(get_org)):
    rows=db.query(ScanJob).filter(ScanJob.org_id==org_id).order_by(ScanJob.created_at.desc()).limit(100).all()
    return [{"id":s.id,"asset_id":s.asset_id,"status":s.status,"profile":s.profile,
      "created_at":s.created_at,"finished_at":s.finished_at,"error":s.error} for s in rows]

@router.get("/findings")
def findings(db:Session=Depends(get_db),org_id:str=Depends(get_org)):
    rows=db.query(Finding).filter(Finding.org_id==org_id,Finding.status=="open").order_by(Finding.risk_score.desc()).limit(200).all()
    return [{"id":f.id,"asset_id":f.asset_id,"title":f.title,"severity":f.severity,
      "risk_score":f.risk_score,"confidence":f.confidence,"description":f.description,
      "evidence":f.evidence,"recommendation":f.recommendation,"created_at":f.created_at,
      "first_seen_at":f.first_seen_at,"last_seen_at":f.last_seen_at,"occurrences":f.occurrences} for f in rows]

@router.get("/audit")
def audit(db:Session=Depends(get_db),org_id:str=Depends(get_org)):
    rows=db.query(AuditEvent).filter(AuditEvent.org_id==org_id).order_by(AuditEvent.created_at.desc()).limit(100).all()
    return [{"id":e.id,"action":e.action,"resource_type":e.resource_type,
      "resource_id":e.resource_id,"details":e.details,"created_at":e.created_at} for e in rows]

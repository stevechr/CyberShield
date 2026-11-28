from fastapi import APIRouter,Depends,HTTPException,Response
from pydantic import BaseModel,Field
from sqlalchemy.orm import Session
from sqlalchemy import func,text
from app.database import get_db
from app.api import get_user
from app.models import User,Organization,Membership,ScanJob,Finding,Asset,AuditEvent
from app.enterprise_models import Lead,Payment,Subscription,Plan,Ticket,TicketMessage,Agent,Incident
from app.config import settings
from app.audit import record_audit
from app.security import hash_password,set_cookies

router=APIRouter(prefix="/api/admin",tags=["platform-admin"])

def platform_admin(user:User=Depends(get_user)):
    if user.email.lower() not in settings.admin_email_set:
        raise HTTPException(403,"Platform administrator access required.")
    if settings.app_env=="production" and not user.mfa_enabled:
        raise HTTPException(403,"Platform administrators must enable MFA.")
    return user

class PlanUpdate(BaseModel):
    name:str=Field(min_length=2,max_length=120)
    description:str=Field(default="",max_length=1000)
    amount_minor:int=Field(ge=1,le=100000000)
    currency:str=Field(default="USD",pattern="^(USD|LKR)$")
    active:bool=True
    features:dict=Field(default_factory=dict)

class AdminBootstrapIn(BaseModel):
    email:str=Field(min_length=5,max_length=320)
    password:str=Field(min_length=12,max_length=128)

@router.get("/bootstrap-status")
def admin_bootstrap_status(db:Session=Depends(get_db)):
    admins=sorted(settings.admin_email_set)
    if not admins:
        return {"needs_setup":False,"admin_email":None}
    exists=db.query(User).filter(func.lower(User.email).in_(admins)).first()
    return {"needs_setup":exists is None,"admin_email":admins[0]}

@router.post("/bootstrap",status_code=201)
def admin_bootstrap(payload:AdminBootstrapIn,response:Response,db:Session=Depends(get_db)):
    email=payload.email.strip().lower()
    if email not in settings.admin_email_set:
        raise HTTPException(403,"Email is not configured as a platform administrator.")
    admins=sorted(settings.admin_email_set)
    if db.query(User).filter(func.lower(User.email).in_(admins)).first():
        raise HTTPException(409,"Admin password is already set. Sign in normally.")
    try:
        pw=hash_password(payload.password)
    except ValueError as exc:
        raise HTTPException(422,str(exc))
    user=User(email=email,password_hash=pw,email_verified=True,is_active=True)
    org=Organization(name="Cybersoft Shield Command")
    db.add_all([user,org]); db.flush()
    db.add(Membership(org_id=org.id,user_id=user.id,role="owner"))
    record_audit(db,org_id=org.id,actor_id=user.id,action="admin.bootstrapped",resource_type="user",resource_id=user.id)
    db.commit()
    set_cookies(response,user.id)
    return {"ok":True,"email":user.email,"mfa_enabled":False}

@router.get("/me")
def admin_me(admin:User=Depends(platform_admin)):
    return {"id":admin.id,"email":admin.email,"mfa_enabled":bool(admin.mfa_enabled)}

@router.get("/overview")
def overview(db:Session=Depends(get_db),admin:User=Depends(platform_admin)):
    count=lambda model: db.query(func.count(model.id)).scalar() or 0
    free_scans=db.execute(text("SELECT COUNT(*) FROM free_va_scan_usage")).scalar() or 0
    mon_total=db.execute(text("SELECT COUNT(*) FROM website_monitors")).scalar() or 0
    mon_up=db.execute(text("SELECT COUNT(*) FROM website_monitors WHERE last_status='up'")).scalar() or 0
    mon_down=db.execute(text("SELECT COUNT(*) FROM website_monitors WHERE last_status='down'")).scalar() or 0
    mon_def=db.execute(text("SELECT COUNT(*) FROM website_monitors WHERE last_status='defaced'")).scalar() or 0
    lic_total=db.execute(text("SELECT COUNT(*) FROM desktop_licenses")).scalar() or 0
    lic_bound=db.execute(text("SELECT COUNT(*) FROM desktop_licenses WHERE device_id IS NOT NULL")).scalar() or 0
    leads_total=count(Lead)
    leads_won=db.query(func.count(Lead.id)).filter(Lead.status=="won").scalar() or 0
    return {"organizations":count(Organization),"users":count(User),"assets":count(Asset),
        "scans":count(ScanJob),"free_scans":int(free_scans),"open_findings":db.query(func.count(Finding.id)).filter(Finding.status=="open").scalar() or 0,
        "payments":count(Payment),"active_subscriptions":db.query(func.count(Subscription.id)).filter(Subscription.status=="active").scalar() or 0,
        "leads_total":leads_total,"leads_won":leads_won,
        "monitors_total":int(mon_total),"monitors_up":int(mon_up),"monitors_down":int(mon_down),"monitors_defaced":int(mon_def),
        "desktop_licenses":int(lic_total),"desktop_licenses_bound":int(lic_bound),
        "open_tickets":db.query(func.count(Ticket.id)).filter(Ticket.status=="open").scalar() or 0,
        "active_agents":db.query(func.count(Agent.id)).filter(Agent.status=="active").scalar() or 0,
        "open_incidents":db.query(func.count(Incident.id)).filter(Incident.status.in_(["open","investigating"])).scalar() or 0}

@router.get("/customers")
def customers(db:Session=Depends(get_db),admin:User=Depends(platform_admin)):
    rows=db.query(Organization).order_by(Organization.created_at.desc()).limit(500).all()
    return [{"id":o.id,"name":o.name,"created_at":o.created_at,
        "members":db.query(func.count(__import__("app.models",fromlist=["Membership"]).Membership.id)).filter(
            __import__("app.models",fromlist=["Membership"]).Membership.org_id==o.id).scalar() or 0,
        "assets":db.query(func.count(Asset.id)).filter(Asset.org_id==o.id).scalar() or 0} for o in rows]

@router.get("/leads")
def leads(db:Session=Depends(get_db),admin:User=Depends(platform_admin)):
    rows=db.query(Lead).order_by(Lead.created_at.desc()).limit(500).all()
    return [{"id":l.id,"name":l.name,"email":l.email,"company":l.company,
        "service_interest":l.service_interest,"message":l.message,"status":l.status,"created_at":l.created_at} for l in rows]

@router.get("/jobs")
def jobs(db:Session=Depends(get_db),admin:User=Depends(platform_admin)):
    rows=db.query(ScanJob).order_by(ScanJob.created_at.desc()).limit(200).all()
    return [{"id":j.id,"org_id":j.org_id,"asset_id":j.asset_id,"status":j.status,
        "profile":j.profile,"error":j.error,"created_at":j.created_at} for j in rows]

class AdminTicketMessage(BaseModel):
    message:str=Field(min_length=1,max_length=10000)
    is_internal:bool=False

class LeadStatus(BaseModel):
    status:str=Field(pattern="^(new|contacted|qualified|proposal|won|lost|spam)$")

@router.patch("/leads/{lead_id}")
def update_lead(lead_id:str,payload:LeadStatus,db:Session=Depends(get_db),admin:User=Depends(platform_admin)):
    lead=db.query(Lead).filter(Lead.id==lead_id).first()
    if not lead: raise HTTPException(404,"Lead not found.")
    lead.status=payload.status
    record_audit(db,actor_id=admin.id,action="admin.lead_status_changed",
        resource_type="lead",resource_id=lead.id,details={"status":payload.status})
    db.commit()
    return {"ok":True,"status":lead.status}

@router.get("/tickets")
def tickets(db:Session=Depends(get_db),admin:User=Depends(platform_admin)):
    rows=db.query(Ticket).order_by(Ticket.updated_at.desc()).limit(500).all()
    return [{"id":t.id,"org_id":t.org_id,"title":t.title,"status":t.status,
        "priority":t.priority,"created_at":t.created_at,"updated_at":t.updated_at} for t in rows]

@router.get("/tickets/{ticket_id}")
def ticket_detail(ticket_id:str,db:Session=Depends(get_db),admin:User=Depends(platform_admin)):
    ticket=db.query(Ticket).filter(Ticket.id==ticket_id).first()
    if not ticket: raise HTTPException(404,"Ticket not found.")
    messages=db.query(TicketMessage).filter(TicketMessage.ticket_id==ticket.id).order_by(TicketMessage.created_at.asc()).all()
    return {"id":ticket.id,"org_id":ticket.org_id,"title":ticket.title,"description":ticket.description,
        "status":ticket.status,"priority":ticket.priority,
        "messages":[{"message":m.message,"is_internal":m.is_internal,"created_at":m.created_at} for m in messages]}

@router.post("/tickets/{ticket_id}/messages",status_code=201)
def admin_ticket_message(ticket_id:str,payload:AdminTicketMessage,db:Session=Depends(get_db),admin:User=Depends(platform_admin)):
    ticket=db.query(Ticket).filter(Ticket.id==ticket_id).first()
    if not ticket: raise HTTPException(404,"Ticket not found.")
    db.add(TicketMessage(ticket_id=ticket.id,author_id=admin.id,
        message=payload.message.strip(),is_internal=payload.is_internal))
    ticket.updated_at=__import__("datetime").datetime.now(__import__("datetime").timezone.utc)
    record_audit(db,org_id=ticket.org_id,actor_id=admin.id,action="admin.ticket_message_added",
        resource_type="ticket",resource_id=ticket.id,details={"internal":payload.is_internal})
    db.commit()
    return {"ok":True}

@router.patch("/tickets/{ticket_id}")
def update_ticket(ticket_id:str,payload:dict,db:Session=Depends(get_db),admin:User=Depends(platform_admin)):
    ticket=db.query(Ticket).filter(Ticket.id==ticket_id).first()
    if not ticket: raise HTTPException(404,"Ticket not found.")
    status=str(payload.get("status",""))
    if status not in ("open","in_progress","waiting_customer","resolved","closed"):
        raise HTTPException(422,"Invalid ticket status.")
    ticket.status=status; ticket.updated_at=__import__("datetime").datetime.now(__import__("datetime").timezone.utc)
    record_audit(db,org_id=ticket.org_id,actor_id=admin.id,action="admin.ticket_status_changed",
        resource_type="ticket",resource_id=ticket.id,details={"status":status})
    db.commit()
    return {"ok":True,"status":ticket.status}

@router.get("/analytics")
def analytics(db:Session=Depends(get_db),admin:User=Depends(platform_admin)):
    active=db.query(Subscription,Plan).join(Plan,Plan.id==Subscription.plan_id).filter(Subscription.status=="active").all()
    mrr_minor=sum(p.amount_minor for s,p in active if p.interval=="month")
    mrr_minor+=sum(round(p.amount_minor/12) for s,p in active if p.interval=="year")
    paid=db.query(func.coalesce(func.sum(Payment.amount_minor),0)).filter(Payment.status=="paid").scalar() or 0
    lic_count=db.execute(text("SELECT COUNT(*) FROM desktop_licenses")).scalar() or 0
    desktop_rev_minor=int(lic_count)*4999
    return {"active_subscriptions":len(active),"estimated_mrr_minor":mrr_minor,
        "lifetime_verified_payments_minor":int(paid),"desktop_licenses_revenue_minor":desktop_rev_minor,
        "total_business_minor":int(paid)+desktop_rev_minor,
        "currency_note":"Totals combine USD/LKR minor units; inspect individual payments before financial reporting."}

@router.get("/monitors")
def list_all_monitors(db:Session=Depends(get_db),admin:User=Depends(platform_admin)):
    rows=db.execute(text("SELECT id,target_url,email,plan_slug,interval_minutes,enabled,last_status,last_status_code,last_checked_at,created_at FROM website_monitors ORDER BY created_at DESC LIMIT 300")).fetchall()
    return [{"id":r[0],"url":r[1],"email":r[2],"plan_slug":r[3],"interval_minutes":r[4],"enabled":bool(r[5]),
        "last_status":r[6],"last_http_code":r[7],"last_checked_at":str(r[8] or ""),"created_at":str(r[9] or "")} for r in rows]

@router.patch("/monitors/{monitor_id}")
def toggle_monitor(monitor_id:str,payload:dict,db:Session=Depends(get_db),admin:User=Depends(platform_admin)):
    enabled=bool(payload.get("enabled",True))
    res=db.execute(text("UPDATE website_monitors SET enabled=:en WHERE id=:id"),{"en":1 if enabled else 0,"id":monitor_id})
    if res.rowcount==0: raise HTTPException(404,"Monitor not found.")
    record_audit(db,actor_id=admin.id,action="admin.monitor_toggled",resource_type="monitor",resource_id=monitor_id,details={"enabled":enabled})
    db.commit()
    return {"ok":True,"enabled":enabled}

@router.delete("/monitors/{monitor_id}")
def delete_monitor(monitor_id:str,db:Session=Depends(get_db),admin:User=Depends(platform_admin)):
    res=db.execute(text("DELETE FROM website_monitors WHERE id=:id"),{"id":monitor_id})
    if res.rowcount==0: raise HTTPException(404,"Monitor not found.")
    record_audit(db,actor_id=admin.id,action="admin.monitor_deleted",resource_type="monitor",resource_id=monitor_id)
    db.commit()
    return {"ok":True}

@router.get("/desktop-licenses")
def list_desktop_licenses(db:Session=Depends(get_db),admin:User=Depends(platform_admin)):
    rows=db.execute(text("SELECT license_key,email,tier,device_id,device_name,activated_at,created_at FROM desktop_licenses ORDER BY created_at DESC LIMIT 300")).fetchall()
    return [{"license_key":r[0],"email":r[1],"tier":r[2],"bound_device_id":r[3],"bound_device_name":r[4],"transfer_count":1 if r[5] else 0,"created_at":str(r[6] or "")} for r in rows]

@router.post("/desktop-licenses/{license_key}/unbind")
def unbind_desktop_license(license_key:str,db:Session=Depends(get_db),admin:User=Depends(platform_admin)):
    res=db.execute(text("UPDATE desktop_licenses SET device_id=NULL,device_name=NULL,certificate_json=NULL WHERE license_key=:lk"),{"lk":license_key})
    if res.rowcount==0: raise HTTPException(404,"License not found.")
    record_audit(db,actor_id=admin.id,action="admin.desktop_license_unbound",resource_type="desktop_license",resource_id=license_key)
    db.commit()
    return {"ok":True}

@router.get("/free-scans")
def list_free_scans(db:Session=Depends(get_db),admin:User=Depends(platform_admin)):
    rows=db.execute(text("SELECT id,org_id,hostname,scanned_at FROM free_va_scan_usage ORDER BY scanned_at DESC LIMIT 100")).fetchall()
    return [{"id":r[0],"ip":r[1],"hostname":r[2],"scanned_at":str(r[3] or "")} for r in rows]

@router.get("/audit")
def list_audit_events(db:Session=Depends(get_db),admin:User=Depends(platform_admin)):
    rows=db.query(AuditEvent).order_by(AuditEvent.created_at.desc()).limit(100).all()
    return [{"id":e.id,"action":e.action,"resource_type":e.resource_type,"resource_id":e.resource_id,"details":e.details,"created_at":e.created_at} for e in rows]

@router.get("/monitor-events")
def list_monitor_events(db:Session=Depends(get_db),admin:User=Depends(platform_admin)):
    rows=db.execute(text("SELECT id,monitor_id,event_type,status_code,latency_ms,detail,created_at FROM website_monitor_events ORDER BY created_at DESC LIMIT 100")).fetchall()
    return [{"id":r[0],"monitor_id":r[1],"event_type":r[2],"status_code":r[3],"latency_ms":r[4],"detail":r[5],"created_at":str(r[6] or "")} for r in rows]

@router.get("/plans")
def plans(db:Session=Depends(get_db),admin:User=Depends(platform_admin)):
    rows=db.query(Plan).order_by(Plan.amount_minor.asc()).all()
    return [{"slug":p.slug,"name":p.name,"description":p.description,"amount_minor":p.amount_minor,
        "currency":p.currency,"interval":p.interval,"features":p.features,"active":p.active} for p in rows]

@router.put("/plans/{slug}")
def update_plan(slug:str,payload:PlanUpdate,db:Session=Depends(get_db),admin:User=Depends(platform_admin)):
    p=db.query(Plan).filter(Plan.slug==slug).first()
    if not p: raise HTTPException(404,"Plan not found.")
    p.name=payload.name; p.description=payload.description; p.amount_minor=payload.amount_minor
    p.currency=payload.currency; p.active=payload.active; p.features=payload.features
    record_audit(db,actor_id=admin.id,action="admin.plan_updated",resource_type="plan",resource_id=p.id,details={"slug":slug})
    db.commit()
    return {"ok":True,"slug":p.slug}

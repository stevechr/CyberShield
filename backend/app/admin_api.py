from fastapi import APIRouter,Depends,HTTPException
from pydantic import BaseModel,Field
from sqlalchemy.orm import Session
from sqlalchemy import func
from app.database import get_db
from app.api import get_user
from app.models import User,Organization,ScanJob,Finding,Asset,AuditEvent
from app.enterprise_models import Lead,Payment,Subscription,Plan,Ticket,TicketMessage,Agent,Incident
from app.config import settings
from app.audit import record_audit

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

@router.get("/overview")
def overview(db:Session=Depends(get_db),admin:User=Depends(platform_admin)):
    count=lambda model: db.query(func.count(model.id)).scalar() or 0
    return {"organizations":count(Organization),"users":count(User),"assets":count(Asset),
        "scans":count(ScanJob),"open_findings":db.query(func.count(Finding.id)).filter(Finding.status=="open").scalar() or 0,
        "payments":count(Payment),"active_subscriptions":db.query(func.count(Subscription.id)).filter(Subscription.status=="active").scalar() or 0,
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
    return {"active_subscriptions":len(active),"estimated_mrr_minor":mrr_minor,
        "lifetime_verified_payments_minor":int(paid),"currency_note":"Totals are not normalized across currencies; inspect individual payments before financial reporting."}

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

from datetime import datetime,timezone
from fastapi import APIRouter,Depends,HTTPException
from pydantic import BaseModel,Field
from sqlalchemy.orm import Session
from app.database import get_db
from app.api import get_user,get_org
from app.models import User
from app.enterprise_models import Ticket,TicketMessage
from app.audit import record_audit

router=APIRouter(prefix="/api/support",tags=["support"])

class TicketIn(BaseModel):
    title:str=Field(min_length=5,max_length=200)
    description:str=Field(min_length=10,max_length=10000)
    priority:str=Field(default="normal",pattern="^(low|normal|high|urgent)$")
class MessageIn(BaseModel):
    message:str=Field(min_length=1,max_length=10000)

@router.get("/tickets")
def list_tickets(db:Session=Depends(get_db),org_id:str=Depends(get_org)):
    rows=db.query(Ticket).filter(Ticket.org_id==org_id).order_by(Ticket.updated_at.desc()).limit(100).all()
    return [{"id":t.id,"title":t.title,"status":t.status,"priority":t.priority,
        "created_at":t.created_at,"updated_at":t.updated_at} for t in rows]

@router.post("/tickets",status_code=201)
def create_ticket(payload:TicketIn,db:Session=Depends(get_db),user:User=Depends(get_user),org_id:str=Depends(get_org)):
    t=Ticket(org_id=org_id,created_by=user.id,title=payload.title.strip(),
        description=payload.description.strip(),priority=payload.priority)
    db.add(t); db.flush()
    db.add(TicketMessage(ticket_id=t.id,author_id=user.id,message=payload.description.strip()))
    record_audit(db,org_id=org_id,actor_id=user.id,action="support.ticket_created",
        resource_type="ticket",resource_id=t.id)
    db.commit()
    return {"id":t.id,"status":t.status}

@router.get("/tickets/{ticket_id}")
def get_ticket(ticket_id:str,db:Session=Depends(get_db),org_id:str=Depends(get_org)):
    t=db.query(Ticket).filter(Ticket.id==ticket_id,Ticket.org_id==org_id).first()
    if not t: raise HTTPException(404,"Ticket not found.")
    msgs=db.query(TicketMessage).filter(TicketMessage.ticket_id==t.id).order_by(TicketMessage.created_at.asc()).all()
    return {"id":t.id,"title":t.title,"description":t.description,"status":t.status,
        "priority":t.priority,"messages":[{"message":m.message,"created_at":m.created_at} for m in msgs if not m.is_internal]}

@router.post("/tickets/{ticket_id}/messages",status_code=201)
def add_message(ticket_id:str,payload:MessageIn,db:Session=Depends(get_db),user:User=Depends(get_user),org_id:str=Depends(get_org)):
    t=db.query(Ticket).filter(Ticket.id==ticket_id,Ticket.org_id==org_id).first()
    if not t: raise HTTPException(404,"Ticket not found.")
    db.add(TicketMessage(ticket_id=t.id,author_id=user.id,message=payload.message.strip()))
    t.updated_at=datetime.now(timezone.utc); db.commit()
    return {"ok":True}

@router.get("/notifications")
def notifications(db:Session=Depends(get_db),user:User=Depends(get_user),org_id:str=Depends(get_org)):
    from app.enterprise_models import Notification
    rows=db.query(Notification).filter(Notification.org_id==org_id).order_by(Notification.created_at.desc()).limit(100).all()
    return [{"id":n.id,"category":n.category,"title":n.title,"message":n.message,
        "read":n.read_at is not None,"created_at":n.created_at} for n in rows]

@router.post("/notifications/{notification_id}/read")
def mark_read(notification_id:str,db:Session=Depends(get_db),org_id:str=Depends(get_org)):
    from app.enterprise_models import Notification
    n=db.query(Notification).filter(Notification.id==notification_id,Notification.org_id==org_id).first()
    if not n: raise HTTPException(404,"Notification not found.")
    n.read_at=datetime.now(timezone.utc); db.commit()
    return {"ok":True}

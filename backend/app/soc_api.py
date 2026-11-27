from datetime import datetime,timezone
from fastapi import APIRouter,Depends,HTTPException
from pydantic import BaseModel,Field
from sqlalchemy.orm import Session
from app.database import get_db
from app.api import get_user,get_org
from app.models import Asset,User,Membership
from app.enterprise_models import Incident,IncidentEvent

router=APIRouter(prefix="/api/soc",tags=["soc"])

class IncidentIn(BaseModel):
    asset_id:str|None=None
    title:str=Field(min_length=5,max_length=220)
    severity:str=Field(default="medium",pattern="^(critical|high|medium|low|info)$")
    description:str=Field(min_length=5,max_length=10000)
class IncidentUpdate(BaseModel):
    status:str=Field(pattern="^(open|investigating|contained|resolved|closed)$")
    assigned_to:str|None=None
class EventIn(BaseModel):
    body:str=Field(min_length=1,max_length=10000)
    event_type:str=Field(default="analyst_note",pattern="^(analyst_note|evidence_added|status_change|response_action)$")
    evidence:dict=Field(default_factory=dict)

@router.get("/incidents")
def list_incidents(db:Session=Depends(get_db),org_id:str=Depends(get_org)):
    rows=db.query(Incident).filter(Incident.org_id==org_id).order_by(Incident.created_at.desc()).limit(200).all()
    return [{"id":i.id,"asset_id":i.asset_id,"title":i.title,"severity":i.severity,
        "status":i.status,"source":i.source,"created_at":i.created_at,"updated_at":i.updated_at} for i in rows]

@router.post("/incidents",status_code=201)
def create_incident(payload:IncidentIn,db:Session=Depends(get_db),user:User=Depends(get_user),org_id:str=Depends(get_org)):
    if payload.asset_id and not db.query(Asset).filter(Asset.id==payload.asset_id,Asset.org_id==org_id).first():
        raise HTTPException(404,"Asset not found.")
    inc=Incident(org_id=org_id,asset_id=payload.asset_id,title=payload.title.strip(),
        severity=payload.severity,status="open",source="customer")
    db.add(inc); db.flush()
    db.add(IncidentEvent(incident_id=inc.id,actor_id=user.id,event_type="created",
        body=payload.description.strip(),evidence={}))
    db.commit()
    return {"id":inc.id,"status":inc.status}

@router.get("/incidents/{incident_id}")
def incident_detail(incident_id:str,db:Session=Depends(get_db),org_id:str=Depends(get_org)):
    inc=db.query(Incident).filter(Incident.id==incident_id,Incident.org_id==org_id).first()
    if not inc: raise HTTPException(404,"Incident not found.")
    events=db.query(IncidentEvent).filter(IncidentEvent.incident_id==inc.id).order_by(IncidentEvent.created_at.asc()).all()
    return {"id":inc.id,"title":inc.title,"severity":inc.severity,"status":inc.status,
        "asset_id":inc.asset_id,"events":[{"type":e.event_type,"body":e.body,"evidence":e.evidence,"created_at":e.created_at} for e in events]}

@router.patch("/incidents/{incident_id}")
def update_incident(incident_id:str,payload:IncidentUpdate,db:Session=Depends(get_db),user:User=Depends(get_user),org_id:str=Depends(get_org)):
    inc=db.query(Incident).filter(Incident.id==incident_id,Incident.org_id==org_id).first()
    if not inc: raise HTTPException(404,"Incident not found.")
    if payload.assigned_to is not None and not db.query(Membership).filter(
        Membership.user_id==payload.assigned_to,Membership.org_id==org_id).first():
        raise HTTPException(422,"Assignee is not a member of this organization.")
    old=inc.status; inc.status=payload.status
    if payload.assigned_to is not None: inc.assigned_to=payload.assigned_to
    inc.updated_at=datetime.now(timezone.utc)
    if payload.status in ("resolved","closed"): inc.closed_at=datetime.now(timezone.utc)
    db.add(IncidentEvent(incident_id=inc.id,actor_id=user.id,event_type="status_change",
        body=f"Status changed from {old} to {payload.status}.",evidence={}))
    db.commit()
    return {"ok":True,"status":inc.status}

@router.post("/incidents/{incident_id}/events",status_code=201)
def add_event(incident_id:str,payload:EventIn,db:Session=Depends(get_db),user:User=Depends(get_user),org_id:str=Depends(get_org)):
    inc=db.query(Incident).filter(Incident.id==incident_id,Incident.org_id==org_id).first()
    if not inc: raise HTTPException(404,"Incident not found.")
    db.add(IncidentEvent(incident_id=inc.id,actor_id=user.id,event_type=payload.event_type,
        body=payload.body.strip(),evidence=payload.evidence))
    inc.updated_at=datetime.now(timezone.utc); db.commit()
    return {"ok":True}

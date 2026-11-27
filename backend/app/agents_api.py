import hashlib,secrets
from datetime import datetime,timezone,timedelta
from fastapi import APIRouter,Depends,HTTPException,Header
from pydantic import BaseModel,Field
from sqlalchemy.orm import Session
from app.database import get_db
from app.api import get_org,get_user
from app.models import Asset,User
from app.enterprise_models import Agent,AgentEnrollment
from app.config import settings
from app.agent_auth import authenticate_agent
from app.audit import record_audit

router=APIRouter(prefix="/api/agents",tags=["local-agent"])

class EnrollmentIn(BaseModel):
    asset_id:str|None=None
class EnrollAgentIn(BaseModel):
    enrollment_code:str=Field(min_length=20,max_length=200)
    name:str=Field(min_length=2,max_length=120)
    platform:str=Field(min_length=2,max_length=60)
class HeartbeatIn(BaseModel):
    hostname:str=Field(min_length=1,max_length=253)
    platform:str=Field(min_length=2,max_length=60)
    agent_version:str=Field(default="3.0.0",max_length=40)
    inventory:dict=Field(default_factory=dict)

@router.post("/enrollments",status_code=201)
def create_enrollment(payload:EnrollmentIn,db:Session=Depends(get_db),user:User=Depends(get_user),org_id:str=Depends(get_org)):
    from app.entitlements import require_entitlement
    require_entitlement(db,org_id,"integrity_monitoring")
    from app.models import Membership
    member=db.query(Membership).filter(Membership.org_id==org_id,Membership.user_id==user.id).first()
    if not member or member.role not in ("owner","admin"):
        raise HTTPException(403,"Organization owner or administrator required.")
    if payload.asset_id and not db.query(Asset).filter(Asset.id==payload.asset_id,Asset.org_id==org_id,
        Asset.status=="verified").first():
        raise HTTPException(404,"Verified asset not found.")
    token=secrets.token_urlsafe(36)
    row=AgentEnrollment(org_id=org_id,asset_id=payload.asset_id,
        token_hash=hashlib.sha256(token.encode()).hexdigest(),
        expires_at=datetime.now(timezone.utc)+timedelta(minutes=settings.agent_enrollment_minutes))
    db.add(row); db.flush()
    record_audit(db,org_id=org_id,actor_id=user.id,action="agent.enrollment_created",
        resource_type="agent_enrollment",resource_id=row.id)
    db.commit()
    return {"enrollment_code":token,"expires_at":row.expires_at,
        "warning":"Copy this code now. It is shown once and expires automatically."}

@router.post("/enroll",status_code=201)
def enroll(payload:EnrollAgentIn,db:Session=Depends(get_db)):
    digest=hashlib.sha256(payload.enrollment_code.encode()).hexdigest()
    row=db.query(AgentEnrollment).filter(AgentEnrollment.token_hash==digest,
        AgentEnrollment.used_at.is_(None),AgentEnrollment.expires_at>datetime.now(timezone.utc)).first()
    if not row: raise HTTPException(400,"Enrollment code invalid, expired or already used.")
    raw=secrets.token_urlsafe(48)
    agent=Agent(org_id=row.org_id,asset_id=row.asset_id,name=payload.name,
        platform=payload.platform,token_hash=hashlib.sha256(raw.encode()).hexdigest(),status="active")
    row.used_at=datetime.now(timezone.utc); db.add(agent); db.commit()
    return {"agent_id":agent.id,"agent_token":raw,"api_base":settings.public_base_url.rstrip("/")+"/api",
        "note":"Store the token securely. It is never displayed again."}

@router.post("/heartbeat")
def heartbeat(payload:HeartbeatIn,db:Session=Depends(get_db),agent:Agent=Depends(authenticate_agent)):
    import json
    if len(json.dumps(payload.inventory,ensure_ascii=False))>262144:
        raise HTTPException(413,"Agent inventory exceeds 256 KB.")
    agent.last_seen=datetime.now(timezone.utc)
    agent.inventory={"hostname":payload.hostname,"platform":payload.platform,
        "agent_version":payload.agent_version,"reported_at":agent.last_seen.isoformat(),
        "inventory":payload.inventory}
    db.commit()
    return {"ok":True,"agent_id":agent.id,"received_at":agent.last_seen}

@router.get("")
def list_agents(db:Session=Depends(get_db),org_id:str=Depends(get_org)):
    rows=db.query(Agent).filter(Agent.org_id==org_id).order_by(Agent.created_at.desc()).all()
    return [{"id":a.id,"asset_id":a.asset_id,"name":a.name,"platform":a.platform,
        "status":a.status,"last_seen":a.last_seen,"inventory":a.inventory} for a in rows]

@router.post("/{agent_id}/revoke")
def revoke(agent_id:str,db:Session=Depends(get_db),user:User=Depends(get_user),org_id:str=Depends(get_org)):
    from app.models import Membership
    member=db.query(Membership).filter(Membership.org_id==org_id,Membership.user_id==user.id).first()
    if not member or member.role not in ("owner","admin"):
        raise HTTPException(403,"Organization owner or administrator required.")
    agent=db.query(Agent).filter(Agent.id==agent_id,Agent.org_id==org_id).first()
    if not agent: raise HTTPException(404,"Agent not found.")
    agent.status="revoked"
    record_audit(db,org_id=org_id,actor_id=user.id,action="agent.revoked",
        resource_type="agent",resource_id=agent.id)
    db.commit()
    return {"ok":True,"status":"revoked"}

from fastapi import APIRouter,Depends,HTTPException
from pydantic import BaseModel,Field
from sqlalchemy.orm import Session
from app.database import get_db
from app.api import get_user,get_org
from app.models import Membership,User
from app.audit import record_audit

router=APIRouter(prefix="/api/team",tags=["team"])
class RoleIn(BaseModel):
    role:str=Field(pattern="^(admin|analyst|member|support)$")

@router.get("/members")
def members(db:Session=Depends(get_db),org_id:str=Depends(get_org)):
    rows=db.query(Membership,User).join(User,User.id==Membership.user_id).filter(Membership.org_id==org_id).all()
    return [{"user_id":u.id,"email":u.email,"role":m.role} for m,u in rows]

@router.patch("/members/{user_id}")
def change_role(user_id:str,payload:RoleIn,db:Session=Depends(get_db),user:User=Depends(get_user),org_id:str=Depends(get_org)):
    actor=db.query(Membership).filter(Membership.org_id==org_id,Membership.user_id==user.id).first()
    if not actor or actor.role not in ("owner","admin"): raise HTTPException(403,"Organization administrator required.")
    target=db.query(Membership).filter(Membership.org_id==org_id,Membership.user_id==user_id).first()
    if not target: raise HTTPException(404,"Member not found.")
    if target.role=="owner": raise HTTPException(403,"Owner role cannot be changed here.")
    target.role=payload.role
    record_audit(db,org_id=org_id,actor_id=user.id,action="team.role_changed",
        resource_type="membership",resource_id=target.id,details={"role":payload.role})
    db.commit()
    return {"ok":True,"role":target.role}

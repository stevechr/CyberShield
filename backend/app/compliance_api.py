from fastapi import APIRouter,Depends,HTTPException
from pydantic import BaseModel,Field
from sqlalchemy.orm import Session
from app.database import get_db
from app.api import get_org,get_user
from app.models import User
from app.enterprise_models import ComplianceAssessment
from app.frameworks import FRAMEWORKS,FRAMEWORK_KEYS

router=APIRouter(prefix="/api/compliance",tags=["compliance"])

class ControlUpdate(BaseModel):
    status:str=Field(pattern="^(not_assessed|implemented|partially_implemented|planned|not_applicable)$")
    notes:str=Field(default="",max_length=5000)
    evidence:dict=Field(default_factory=dict)

@router.get("/frameworks")
def frameworks():
    return [{"key":key,"name":name,"controls":[{"id":cid,"description":desc} for cid,desc in FRAMEWORKS[name]]}
        for key,name in FRAMEWORK_KEYS.items()]

@router.get("/assessments")
def assessments(db:Session=Depends(get_db),org_id:str=Depends(get_org)):
    rows=db.query(ComplianceAssessment).filter(ComplianceAssessment.org_id==org_id).all()
    return [{"framework":r.framework,"control_id":r.control_id,"status":r.status,
        "notes":r.notes,"evidence":r.evidence,"updated_at":r.updated_at} for r in rows]

@router.put("/assessments/{framework_key}/{control_id}")
def update(framework_key:str,control_id:str,payload:ControlUpdate,db:Session=Depends(get_db),
           user:User=Depends(get_user),org_id:str=Depends(get_org)):
    framework=FRAMEWORK_KEYS.get(framework_key)
    if not framework or control_id not in {x[0] for x in FRAMEWORKS[framework]}:
        raise HTTPException(404,"Unknown framework control.")
    row=db.query(ComplianceAssessment).filter(ComplianceAssessment.org_id==org_id,
        ComplianceAssessment.framework==framework,ComplianceAssessment.control_id==control_id).first()
    if not row:
        row=ComplianceAssessment(org_id=org_id,framework=framework,control_id=control_id,updated_by=user.id)
        db.add(row)
    row.status=payload.status; row.notes=payload.notes; row.evidence=payload.evidence; row.updated_by=user.id
    db.commit()
    return {"ok":True,"status":row.status,"disclaimer":"Self-assessment record only; not a certification or audit opinion."}

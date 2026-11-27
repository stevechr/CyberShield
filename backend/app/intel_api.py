from fastapi import APIRouter,Depends,HTTPException,Query
from sqlalchemy.orm import Session
from sqlalchemy import func
from app.database import get_db
from app.api import get_org
from app.models import User
from app.admin_api import platform_admin
from app.enterprise_models import ThreatRecord
router=APIRouter(prefix="/api/threat-intel",tags=["threat-intelligence"])

@router.get("/status")
def status(db:Session=Depends(get_db),org_id:str=Depends(get_org)):
    count=db.query(func.count(ThreatRecord.id)).scalar() or 0
    latest=db.query(func.max(ThreatRecord.updated_at)).scalar()
    return {"source":"CISA KEV","records":count,"last_sync":latest,
        "note":"This is the shared public CISA KEV catalogue, not a tenant-specific threat feed."}

@router.get("/kev")
def search_kev(q:str=Query(default="",max_length=100),limit:int=Query(default=50,ge=1,le=200),
               db:Session=Depends(get_db),org_id:str=Depends(get_org)):
    from app.entitlements import require_entitlement
    require_entitlement(db,org_id,"threat_intelligence")
    query=db.query(ThreatRecord)
    if q:
        like=f"%{q}%"
        query=query.filter((ThreatRecord.cve_id.ilike(like))|(ThreatRecord.vendor.ilike(like))|
            (ThreatRecord.product.ilike(like))|(ThreatRecord.title.ilike(like)))
    rows=query.order_by(ThreatRecord.date_added.desc()).limit(limit).all()
    return [{"cve_id":r.cve_id,"vendor":r.vendor,"product":r.product,"title":r.title,
        "description":r.description,"date_added":r.date_added,"due_date":r.due_date,
        "known_ransomware":r.known_ransomware,"required_action":r.required_action,
        "source":r.source,"updated_at":r.updated_at} for r in rows]

@router.post("/kev/sync",status_code=202)
def sync_kev(user:User=Depends(platform_admin)):
    from app.intel_worker import sync_kev
    task=sync_kev.delay()
    return {"task_id":task.id,"status":"queued"}

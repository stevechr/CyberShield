from fastapi import APIRouter,Depends,HTTPException
from pydantic import BaseModel,Field
from sqlalchemy.orm import Session
from app.database import get_db
from app.api import get_user,get_org
from app.models import Asset,AuthorizationGrant,MonitorCheck,User
from app.enterprise_models import MonitoringConfig
from app.entitlements import require_entitlement

router=APIRouter(prefix="/api/monitoring",tags=["monitoring"])
class ConfigIn(BaseModel):
    interval_minutes:int=Field(default=15,ge=5,le=1440)
    enabled:bool=True

@router.get("/config")
def list_config(db:Session=Depends(get_db),org_id:str=Depends(get_org)):
    rows=db.query(MonitoringConfig).filter(MonitoringConfig.org_id==org_id).all()
    return [{"asset_id":c.asset_id,"interval_minutes":c.interval_minutes,"enabled":c.enabled,
        "last_checked_at":c.last_checked_at} for c in rows]

@router.put("/config/{asset_id}")
def update_config(asset_id:str,payload:ConfigIn,db:Session=Depends(get_db),org_id:str=Depends(get_org)):
    require_entitlement(db,org_id,"monitoring")
    asset=db.query(Asset).filter(Asset.id==asset_id,Asset.org_id==org_id,Asset.status=="verified").first()
    if not asset: raise HTTPException(404,"Verified asset not found.")
    cfg=db.query(MonitoringConfig).filter(MonitoringConfig.org_id==org_id,MonitoringConfig.asset_id==asset_id).first()
    if not cfg:
        cfg=MonitoringConfig(org_id=org_id,asset_id=asset_id); db.add(cfg)
    cfg.interval_minutes=payload.interval_minutes; cfg.enabled=payload.enabled; db.commit()
    return {"asset_id":asset_id,"interval_minutes":cfg.interval_minutes,"enabled":cfg.enabled}

@router.post("/run/{asset_id}",status_code=202)
def run_now(asset_id:str,db:Session=Depends(get_db),org_id:str=Depends(get_org)):
    from app.monitoring_worker import check_asset
    require_entitlement(db,org_id,"monitoring")
    asset=db.query(Asset).filter(Asset.id==asset_id,Asset.org_id==org_id,Asset.status=="verified").first()
    if not asset: raise HTTPException(404,"Verified asset not found.")
    from datetime import datetime,timezone
    grant=db.query(AuthorizationGrant).filter(AuthorizationGrant.org_id==org_id,
        AuthorizationGrant.asset_id==asset_id,AuthorizationGrant.expires_at>datetime.now(timezone.utc)).first()
    if not grant: raise HTTPException(403,"Authorization grant required.")
    task=check_asset.delay(org_id,asset_id)
    return {"task_id":task.id,"status":"queued"}

@router.get("/history/{asset_id}")
def history(asset_id:str,db:Session=Depends(get_db),org_id:str=Depends(get_org)):
    asset=db.query(Asset).filter(Asset.id==asset_id,Asset.org_id==org_id).first()
    if not asset: raise HTTPException(404,"Asset not found.")
    rows=db.query(MonitorCheck).filter(MonitorCheck.org_id==org_id,MonitorCheck.asset_id==asset_id).order_by(MonitorCheck.checked_at.desc()).limit(200).all()
    return [{"check_type":r.check_type,"status":r.status,"latency_ms":r.latency_ms,
        "evidence":r.evidence,"checked_at":r.checked_at} for r in rows]

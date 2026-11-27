from fastapi import APIRouter,Depends,HTTPException
from sqlalchemy.orm import Session
from app.database import get_db
from app.api import get_org
from app.models import Asset,AuthorizationGrant
from app.enterprise_models import DiscoveredAsset
from app.entitlements import require_entitlement

router=APIRouter(prefix="/api/easm",tags=["attack-surface"])

@router.post("/{asset_id}/discover",status_code=202)
def discover(asset_id:str,db:Session=Depends(get_db),org_id:str=Depends(get_org)):
    require_entitlement(db,org_id,"attack_surface")
    asset=db.query(Asset).filter(Asset.id==asset_id,Asset.org_id==org_id,Asset.status=="verified").first()
    if not asset: raise HTTPException(404,"Verified root domain not found.")
    grant=db.query(AuthorizationGrant).filter(AuthorizationGrant.org_id==org_id,
        AuthorizationGrant.asset_id==asset_id).first()
    if not grant: raise HTTPException(403,"Active authorization grant required.")
    from app.easm_worker import discover_subdomains
    task=discover_subdomains.delay(org_id,asset_id)
    return {"task_id":task.id,"status":"queued","mode":"passive_certificate_transparency"}

@router.get("/discovered")
def discovered(db:Session=Depends(get_db),org_id:str=Depends(get_org)):
    rows=db.query(DiscoveredAsset).filter(DiscoveredAsset.org_id==org_id).order_by(DiscoveredAsset.last_seen.desc()).limit(500).all()
    return [{"id":r.id,"root_asset_id":r.root_asset_id,"hostname":r.hostname,
        "source":r.source,"status":r.status,"first_seen":r.first_seen,"last_seen":r.last_seen} for r in rows]

from datetime import datetime, timezone
import httpx
from app.worker import celery_app
from app.database import SessionLocal
from app.models import Asset, AuthorizationGrant
from app.enterprise_models import DiscoveredAsset
from app.scanner import normalize_hostname

@celery_app.task(name="app.easm_worker.discover_subdomains",max_retries=1)
def discover_subdomains(org_id,asset_id):
    db=SessionLocal()
    try:
        root=db.query(Asset).filter(Asset.id==asset_id,Asset.org_id==org_id,Asset.status=="verified").first()
        now=datetime.now(timezone.utc)
        grant=db.query(AuthorizationGrant).filter(AuthorizationGrant.org_id==org_id,
            AuthorizationGrant.asset_id==asset_id,AuthorizationGrant.expires_at>now).first()
        if not root or not grant: return {"status":"blocked"}
        from app.entitlements import has_entitlement
        if not has_entitlement(db,org_id,"attack_surface"): return {"status":"entitlement_required"}
        # Passive certificate-transparency lookup only. No active probing of discovered names.
        url="https://crt.sh/"
        with httpx.Client(timeout=20,follow_redirects=True,headers={"User-Agent":"CybersoftShield-EASM/2.0"}) as client:
            response=client.get(url,params={"q":f"%.{root.hostname}","output":"json"})
            response.raise_for_status()
            rows=response.json()
        found=set()
        for row in rows[:10000]:
            for raw in str(row.get("name_value","")).splitlines():
                name=raw.strip().lower().lstrip("*.")
                try: name=normalize_hostname(name)
                except Exception: continue
                if name==root.hostname or name.endswith("."+root.hostname): found.add(name)
        added=0
        for name in sorted(found):
            item=db.query(DiscoveredAsset).filter(DiscoveredAsset.org_id==org_id,
                DiscoveredAsset.hostname==name).first()
            if item: item.last_seen=now
            else:
                db.add(DiscoveredAsset(org_id=org_id,root_asset_id=asset_id,hostname=name,
                    source="certificate_transparency",status="discovered_unverified",
                    first_seen=now,last_seen=now)); added+=1
        db.commit()
        return {"discovered":len(found),"added":added,"active_scans_started":0}
    except Exception:
        db.rollback(); raise
    finally: db.close()

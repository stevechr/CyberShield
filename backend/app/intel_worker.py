from datetime import datetime, timezone
import httpx
from app.worker import celery_app
from app.database import SessionLocal
from app.enterprise_models import ThreatRecord

KEV_URL="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

@celery_app.task(name="app.intel_worker.sync_kev",max_retries=2,default_retry_delay=300)
def sync_kev():
    with httpx.Client(timeout=25,follow_redirects=True,headers={"User-Agent":"CybersoftShield-ThreatIntel/2.0"}) as client:
        response=client.get(KEV_URL); response.raise_for_status(); payload=response.json()
    rows=payload.get("vulnerabilities",[])
    db=SessionLocal(); added=0; updated=0
    try:
        for item in rows:
            cve=item.get("cveID")
            if not cve: continue
            record=db.query(ThreatRecord).filter(ThreatRecord.cve_id==cve).first()
            values=dict(vendor=item.get("vendorProject",""),product=item.get("product",""),
                title=item.get("vulnerabilityName",""),description=item.get("shortDescription",""),
                date_added=item.get("dateAdded",""),due_date=item.get("dueDate",""),
                known_ransomware=item.get("knownRansomwareCampaignUse","Unknown"),
                required_action=item.get("requiredAction",""),source="CISA KEV",
                updated_at=datetime.now(timezone.utc))
            if record:
                for k,v in values.items(): setattr(record,k,v)
                updated+=1
            else:
                db.add(ThreatRecord(cve_id=cve,**values)); added+=1
        db.commit()
        return {"catalog_count":len(rows),"added":added,"updated":updated,"catalog_version":payload.get("catalogVersion")}
    except Exception:
        db.rollback(); raise
    finally: db.close()

from datetime import datetime,timezone
from celery import Celery
from app.config import settings
from app.database import SessionLocal
from app.models import Asset,AuthorizationGrant,ScanJob,Finding,MonitorCheck
from app.scanner import run_safe_assessment
from app.risk import contextual_risk
from app.network_assessment import run_nmap_safe

celery_app=Celery("cybersoft_shield",broker=settings.redis_url,backend=settings.redis_url)
celery_app.conf.update(task_serializer="json",accept_content=["json"],result_serializer="json",
    task_acks_late=True,task_reject_on_worker_lost=True,worker_prefetch_multiplier=1,
    task_time_limit=180,task_soft_time_limit=160,task_track_started=True,
    broker_connection_retry_on_startup=True,result_expires=3600,
    broker_transport_options={"visibility_timeout":240},
    worker_send_task_events=True,task_send_sent_event=True,
    task_routes={
        "app.worker.execute_scan":{"queue":"scan"},
        "app.monitoring_worker.*":{"queue":"monitoring"},
        "app.intel_worker.*":{"queue":"intel"},
        "app.easm_worker.*":{"queue":"easm"},
        "app.notification_worker.*":{"queue":"notifications"},
    })

@celery_app.task(name="app.worker.execute_scan",bind=True,max_retries=1)
def execute_scan(self,scan_id):
    db=SessionLocal()
    try:
        job=db.query(ScanJob).filter(ScanJob.id==scan_id).first()
        if not job or job.status not in {"queued","retry"}: return
        asset=db.query(Asset).filter(Asset.id==job.asset_id,Asset.org_id==job.org_id).first()
        grant=db.query(AuthorizationGrant).filter(AuthorizationGrant.asset_id==job.asset_id,
          AuthorizationGrant.org_id==job.org_id,AuthorizationGrant.expires_at>datetime.now(timezone.utc)).first()
        if not asset or asset.status!="verified" or not grant or job.profile not in (grant.scope or ""):
            job.status="blocked"; job.error="Asset verification, authorization grant or profile scope is invalid/expired."
            job.finished_at=datetime.now(timezone.utc); db.commit(); return
        from app.entitlements import has_entitlement
        if settings.billing_enforce_entitlements and not has_entitlement(db,job.org_id,"vulnerability_assessment"):
            job.status="blocked"; job.error="Vulnerability assessment entitlement is no longer active."
            job.finished_at=datetime.now(timezone.utc); db.commit(); return
        job.status="running"; job.started_at=datetime.now(timezone.utc); db.commit()
        if job.profile=="safe_network_baseline":
            network_result=run_nmap_safe(asset.hostname)
            result={"checks":[{"type":"nmap_service_inventory","status":network_result["status"],
                "evidence":network_result}] ,"findings":[]}
        else:
            result=run_safe_assessment(asset.hostname)
        for c in result["checks"]:
            ev=c.get("evidence",{})
            db.add(MonitorCheck(org_id=job.org_id,asset_id=asset.id,scan_id=job.id,
              check_type=c["type"],status=c["status"],latency_ms=ev.get("latency_ms"),evidence=ev))
        observed=set()
        observed_at=datetime.now(timezone.utc)
        for f in result["findings"]:
            observed.add(f["fingerprint"])
            score=contextual_risk(f["severity"],internet_exposed=True,evidence_confidence=f["confidence"])
            finding=db.query(Finding).filter(Finding.org_id==job.org_id,Finding.asset_id==asset.id,
                Finding.fingerprint==f["fingerprint"],Finding.status=="open").first()
            if finding:
                finding.scan_id=job.id
                finding.title=f["title"]; finding.severity=f["severity"]
                finding.confidence=f["confidence"]; finding.risk_score=score
                finding.description=f["description"]; finding.evidence=f["evidence"]
                finding.recommendation=f["recommendation"]
                finding.last_seen_at=observed_at; finding.occurrences=(finding.occurrences or 1)+1
            else:
                db.add(Finding(org_id=job.org_id,asset_id=asset.id,scan_id=job.id,
                  fingerprint=f["fingerprint"],title=f["title"],severity=f["severity"],
                  confidence=f["confidence"],risk_score=score,description=f["description"],
                  evidence=f["evidence"],recommendation=f["recommendation"],
                  first_seen_at=observed_at,last_seen_at=observed_at,occurrences=1))
        # A clean, completed web response can close findings no longer observed.
        if job.profile=="safe_web_baseline" and any(
            c["type"] in ("https_head","http_head") and c["status"]=="passed" for c in result["checks"]):
            stale=db.query(Finding).filter(Finding.org_id==job.org_id,Finding.asset_id==asset.id,
                Finding.status=="open").all()
            for finding in stale:
                if finding.fingerprint not in observed:
                    finding.status="resolved"
                    finding.last_seen_at=observed_at
        job.status="completed"; job.finished_at=datetime.now(timezone.utc); db.commit()
        return {"scan_id":scan_id,"checks":len(result["checks"]),"findings":len(result["findings"])}
    except Exception as exc:
        db.rollback()
        job=db.query(ScanJob).filter(ScanJob.id==scan_id).first()
        if job:
            final_attempt=self.request.retries>=self.max_retries
            job.status="failed" if final_attempt else "retry"
            job.error=type(exc).__name__
            if final_attempt: job.finished_at=datetime.now(timezone.utc)
            db.commit()
        if self.request.retries<self.max_retries:
            raise self.retry(exc=exc,countdown=min(15*(2**self.request.retries),120))
        raise
    finally: db.close()

# Register enterprise scheduled tasks in the worker process.
celery_app.conf.beat_schedule = {
    "monitoring-dispatch-every-5-minutes": {
        "task": "app.monitoring_worker.scheduled_monitoring",
        "schedule": 300.0,
    },
    "cisa-kev-sync-every-6-hours": {
        "task": "app.intel_worker.sync_kev",
        "schedule": 21600.0,
    },
    "notification-email-dispatch-every-minute": {
        "task": "app.notification_worker.dispatch_notification_emails",
        "schedule": 60.0,
    },
}
import app.monitoring_worker
import app.easm_worker
import app.intel_worker
import app.notification_worker

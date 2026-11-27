from datetime import datetime, timezone, timedelta
from app.worker import celery_app
from app.database import SessionLocal
from app.models import Asset, AuthorizationGrant, MonitorCheck, ScanJob, Membership
from app.enterprise_models import MonitoringConfig, Incident, IncidentEvent, Notification
from app.monitoring_engine import run_monitoring

def _aware_utc(value):
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value

def _active_grant(db, asset):
    now=datetime.now(timezone.utc)
    return db.query(AuthorizationGrant).filter(
        AuthorizationGrant.org_id==asset.org_id,AuthorizationGrant.asset_id==asset.id,
        AuthorizationGrant.expires_at>now).first()

@celery_app.task(name="app.monitoring_worker.scheduled_monitoring")
def scheduled_monitoring():
    db=SessionLocal()
    try:
        now=datetime.now(timezone.utc)
        configs=db.query(MonitoringConfig).filter(MonitoringConfig.enabled.is_(True)).all()
        queued=0
        for cfg in configs:
            last=_aware_utc(cfg.last_checked_at)
            due=last is None or (now-last)>=timedelta(minutes=cfg.interval_minutes)
            if due:
                check_asset.delay(cfg.org_id,cfg.asset_id)
                cfg.last_checked_at=now
                queued+=1
        db.commit()
        return {"queued":queued}
    finally: db.close()

@celery_app.task(name="app.monitoring_worker.check_asset",bind=True,max_retries=2)
def check_asset(self,org_id,asset_id):
    db=SessionLocal()
    try:
        asset=db.query(Asset).filter(Asset.id==asset_id,Asset.org_id==org_id,Asset.status=="verified").first()
        if not asset or not _active_grant(db,asset): return {"status":"blocked"}
        from app.entitlements import has_entitlement
        if not has_entitlement(db,org_id,"monitoring"): return {"status":"entitlement_required"}
        member=db.query(Membership).filter(Membership.org_id==org_id).first()
        if not member: return {"status":"blocked"}
        job=ScanJob(org_id=org_id,asset_id=asset_id,requested_by=member.user_id,
            status="running",profile="monitoring")
        db.add(job); db.flush()
        result=run_monitoring(asset.hostname)
        now=datetime.now(timezone.utc)
        for item in result["checks"]:
            ev=item.get("evidence",{})
            db.add(MonitorCheck(org_id=org_id,asset_id=asset_id,scan_id=job.id,
                check_type=item["type"],status=item["status"],latency_ms=ev.get("latency_ms"),evidence=ev))
        # Alert on TLS expiry/validation failures with a 24-hour deduplication window.
        for check in result["checks"]:
            if check["type"] in ("tls_expiry","tls_validation"):
                title=f"TLS certificate requires attention: {asset.hostname}"
                recent=db.query(Notification).filter(Notification.org_id==org_id,
                    Notification.category=="tls",Notification.resource_id==asset.id,
                    Notification.created_at>=now-timedelta(hours=24)).first()
                if not recent:
                    days=check.get("evidence",{}).get("days_remaining",check.get("evidence",{}).get("tls_days_left"))
                    detail=f"Certificate status for {asset.hostname} needs attention."
                    if days is not None: detail+=f" Reported days remaining: {days}."
                    db.add(Notification(org_id=org_id,category="tls",title=title,message=detail,
                        resource_type="asset",resource_id=asset.id))
        if result["state"]=="down":
            existing=db.query(Incident).filter(Incident.org_id==org_id,Incident.asset_id==asset_id,
                Incident.status.in_(["open","investigating"]),Incident.source=="website_monitor").first()
            if not existing:
                inc=Incident(org_id=org_id,asset_id=asset_id,title=f"Website availability failure: {asset.hostname}",
                    severity="high",status="open",source="website_monitor")
                db.add(inc); db.flush()
                db.add(IncidentEvent(incident_id=inc.id,event_type="monitoring_detection",
                    body="HTTP and HTTPS checks failed. This indicates an availability problem, not confirmed compromise.",
                    evidence=result["evidence"]))
                db.add(Notification(org_id=org_id,category="availability",title="Website appears unavailable",
                    message=f"Monitoring could not reach {asset.hostname} over HTTP or HTTPS.",
                    resource_type="incident",resource_id=inc.id))
        elif result["state"]=="up":
            open_inc=db.query(Incident).filter(Incident.org_id==org_id,Incident.asset_id==asset_id,
                Incident.status.in_(["open","investigating"]),Incident.source=="website_monitor").first()
            if open_inc:
                db.add(IncidentEvent(incident_id=open_inc.id,event_type="recovery_detected",
                    body="Website responded to monitoring checks. Analyst/customer closure is still required.",
                    evidence=result["evidence"]))
                db.add(Notification(org_id=org_id,category="availability",title="Website responding again",
                    message=f"{asset.hostname} is responding to monitoring checks.",
                    resource_type="incident",resource_id=open_inc.id))
        job.status="completed"; job.finished_at=datetime.now(timezone.utc)
        db.commit()
        return {"asset":asset.hostname,"state":result["state"],"checks":len(result["checks"])}
    except Exception as exc:
        db.rollback()
        cfg=db.query(MonitoringConfig).filter(MonitoringConfig.org_id==org_id,
            MonitoringConfig.asset_id==asset_id).first()
        if cfg:
            cfg.last_checked_at=None
            db.commit()
        if self.request.retries<self.max_retries:
            raise self.retry(exc=exc,countdown=min(30*(2**self.request.retries),180))
        raise
    finally: db.close()

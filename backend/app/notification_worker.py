from datetime import datetime, timezone, timedelta
from app.worker import celery_app
from app.database import SessionLocal
from app.enterprise_models import Notification
from app.models import Membership, User
from app.notification_service import smtp_status, send_email

@celery_app.task(name="app.notification_worker.dispatch_notification_emails")
def dispatch_notification_emails():
    if not smtp_status()["configured"]:
        return {"sent":0,"skipped":"smtp_not_configured"}
    db=SessionLocal()
    sent=0
    try:
        now=datetime.now(timezone.utc)
        pending=db.query(Notification).filter(
            Notification.email_sent_at.is_(None),
            Notification.email_attempts<5,
            Notification.created_at>=now-timedelta(days=7)
        ).order_by(Notification.created_at.asc()).limit(100).all()
        for item in pending:
            if item.user_id:
                recipients=db.query(User).filter(User.id==item.user_id,User.is_active.is_(True),
                    User.email_verified.is_(True)).all()
            else:
                recipients=db.query(User).join(Membership,Membership.user_id==User.id).filter(
                    Membership.org_id==item.org_id,Membership.role.in_(("owner","admin")),
                    User.is_active.is_(True),User.email_verified.is_(True)).all()
            addresses=sorted({u.email for u in recipients})
            if not addresses:
                item.email_sent_at=now
                item.email_last_error="no_verified_recipients"
                continue
            try:
                result=send_email(addresses,f"[Cybersoft Shield] {item.title}",item.message)
                if result.get("sent"):
                    item.email_sent_at=now
                    item.email_last_error=None
                    sent+=1
                else:
                    item.email_attempts+=1
                    item.email_last_error=str(result.get("reason","delivery_unavailable"))[:80]
            except Exception as exc:
                item.email_attempts+=1
                item.email_last_error=type(exc).__name__
        db.commit()
        return {"sent":sent,"processed":len(pending)}
    finally:
        db.close()

from datetime import datetime, timezone
from sqlalchemy.orm import Session
from app.enterprise_models import Subscription, Plan

def active_subscription(db: Session, org_id: str):
    now = datetime.now(timezone.utc)
    rows = db.query(Subscription, Plan).join(Plan, Plan.id == Subscription.plan_id).filter(
        Subscription.org_id == org_id,
        Subscription.status.in_(["active", "trialing"]),
        Subscription.current_period_end > now,
        Plan.active.is_(True)
    ).order_by(Subscription.current_period_end.desc()).all()
    return rows[0] if rows else None

def has_entitlement(db: Session, org_id: str, feature: str) -> bool:
    row = active_subscription(db, org_id)
    if not row: return False
    subscription, plan = row
    return bool((plan.features or {}).get(feature, False))

def require_entitlement(db: Session, org_id: str, feature: str):
    from fastapi import HTTPException
    if not has_entitlement(db, org_id, feature):
        raise HTTPException(402, f"An active plan with '{feature}' entitlement is required.")

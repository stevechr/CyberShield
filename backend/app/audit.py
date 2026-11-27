from app.models import AuditEvent
def record_audit(db, *, org_id=None, actor_id=None, action, resource_type, resource_id=None, details=None):
    db.add(AuditEvent(org_id=org_id,actor_id=actor_id,action=action,
        resource_type=resource_type,resource_id=resource_id,details=details or {}))

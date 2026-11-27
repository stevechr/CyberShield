import hashlib, hmac
from fastapi import Header, HTTPException, Depends
from sqlalchemy.orm import Session
from app.database import get_db
from app.enterprise_models import Agent

def authenticate_agent(authorization: str | None = Header(default=None), db: Session=Depends(get_db)):
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401,"Agent token required.")
    token=authorization[7:].strip()
    digest=hashlib.sha256(token.encode()).hexdigest()
    agent=db.query(Agent).filter(Agent.token_hash==digest,Agent.status=="active").first()
    if not agent or not hmac.compare_digest(agent.token_hash,digest):
        raise HTTPException(401,"Agent token invalid or revoked.")
    from app.entitlements import has_entitlement
    if not has_entitlement(db,agent.org_id,"integrity_monitoring"):
        raise HTTPException(402,"An active integrity-monitoring entitlement is required.")
    return agent

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy.orm import Session
from app.database import get_db
from app.enterprise_models import Lead

router=APIRouter(prefix="/api/public",tags=["public"])

class LeadIn(BaseModel):
    name:str=Field(min_length=2,max_length=120)
    email:EmailStr
    company:str=Field(default="",max_length=160)
    service_interest:str=Field(default="",max_length=100)
    message:str=Field(min_length=10,max_length=5000)

@router.post("/leads",status_code=201)
def create_lead(payload:LeadIn,db:Session=Depends(get_db)):
    row=Lead(name=payload.name.strip(),email=str(payload.email).lower(),company=payload.company.strip(),
        service_interest=payload.service_interest.strip(),message=payload.message.strip())
    db.add(row); db.commit()
    return {"id":row.id,"status":"received","message":"Your enquiry has been recorded."}

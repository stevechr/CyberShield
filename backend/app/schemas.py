from pydantic import BaseModel, Field, EmailStr
class RegisterIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12,max_length=128)
    organization_name: str = Field(min_length=2,max_length=160)
class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1,max_length=128)
class EmailOnlyIn(BaseModel):
    email: EmailStr
class AssetIn(BaseModel):
    hostname: str = Field(min_length=3,max_length=253)
class ScanCreateIn(BaseModel):
    profile: str = Field(default="safe_web_baseline",pattern="^(safe_web_baseline|safe_network_baseline)$")

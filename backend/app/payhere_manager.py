import base64, time
import httpx
from app.config import settings

_token=None
_token_expires=0.0

def _base():
    return "https://sandbox.payhere.lk" if settings.payhere_sandbox else "https://www.payhere.lk"

def _access_token():
    global _token,_token_expires
    if _token and time.monotonic() < _token_expires-30:
        return _token
    if not settings.payhere_app_id or not settings.payhere_app_secret:
        raise RuntimeError("PayHere App ID and App Secret are required for subscription management.")
    encoded=base64.b64encode(f"{settings.payhere_app_id}:{settings.payhere_app_secret}".encode()).decode()
    with httpx.Client(timeout=20) as client:
        response=client.post(_base()+"/merchant/v1/oauth/token",
            headers={"Authorization":"Basic "+encoded},
            data={"grant_type":"client_credentials"})
        response.raise_for_status()
        data=response.json()
    token=data.get("access_token")
    if not token: raise RuntimeError("PayHere OAuth did not return an access token.")
    _token=token
    _token_expires=time.monotonic()+int(data.get("expires_in",600))
    return _token

def manage_subscription(action: str, subscription_id: str):
    if action not in {"cancel","retry"}:
        raise ValueError("Unsupported PayHere subscription action.")
    token=_access_token()
    with httpx.Client(timeout=25) as client:
        response=client.post(_base()+f"/merchant/v1/subscription/{action}",
            headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"},
            json={"subscription_id":int(subscription_id) if str(subscription_id).isdigit() else subscription_id})
        response.raise_for_status()
        data=response.json()
    if data.get("status")!=1:
        raise RuntimeError(str(data.get("msg","PayHere subscription operation failed.")))
    return data

import shutil
from fastapi import APIRouter,Depends
from app.api import get_user
from app.models import User
from app.config import settings
from app.notification_service import smtp_status
from app.admin_api import platform_admin

router=APIRouter(prefix="/api/system",tags=["system"])
@router.get("/integrations")
def integration_status(user:User=Depends(platform_admin)):
    return {
      "payments":{"provider":"PayHere","checkout_configured":bool(settings.payhere_merchant_id and settings.payhere_merchant_secret),
          "subscription_management_configured":bool(settings.payhere_app_id and settings.payhere_app_secret),
          "mode":"sandbox" if settings.payhere_sandbox else "live"},
      "email":smtp_status(),
      "ai":{"provider":settings.ai_provider,"configured":(settings.ai_provider=="openai" and bool(settings.openai_api_key)) or settings.ai_provider=="ollama"},
      "malware":{"provider":"ClamAV","configured":bool(settings.clamd_host),"host":settings.clamd_host,
          "runtime_status":"not_probed","note":"ClamAV service availability and signature database are confirmed only during a scan."},
      "network_scanning":{"provider":"Nmap","binary_available":bool(shutil.which("nmap"))},
      "threat_intelligence":{"provider":"CISA KEV","source":"official public JSON catalog","sync_task":"scheduled every six hours"},
      "external_integrations":{"VirusTotal":"not_configured","AbuseIPDB":"not_configured","URLScan":"not_configured","NVD":"not_configured"}
    }

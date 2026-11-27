import os, smtplib
from email.message import EmailMessage
from app.config import settings

def smtp_status():
    return {"configured":bool(settings.smtp_host and settings.smtp_from and settings.smtp_username and settings.smtp_password),
            "host":settings.smtp_host or None}

def send_email(to_email,subject,body):
    if not smtp_status()["configured"]:
        return {"sent":False,"reason":"smtp_not_configured"}
    msg=EmailMessage(); msg["From"]=settings.smtp_from
    recipients=[to_email] if isinstance(to_email,str) else list(to_email)
    recipients=[x for x in recipients if x]
    if not recipients: return {"sent":False,"reason":"no_recipients"}
    msg["To"]=", ".join(recipients)
    msg["Subject"]=subject; msg.set_content(body)
    with smtplib.SMTP(settings.smtp_host,settings.smtp_port,timeout=15) as server:
        server.starttls()
        server.login(settings.smtp_username,settings.smtp_password)
        server.send_message(msg,to_addrs=recipients)
    return {"sent":True}

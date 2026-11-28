import uuid, hashlib, hmac
from datetime import datetime, timezone, timedelta
from decimal import Decimal
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from app.database import get_db
from app.api import get_user,get_org
from app.models import User
from app.enterprise_models import Plan,Subscription,Payment,Invoice
from app.payment_gateway import money,amount_to_minor,payhere_checkout_hash,verify_payhere_notification,checkout_url
from app.config import settings
from app.audit import record_audit

router=APIRouter(prefix="/api/billing",tags=["billing"])

def _aware_utc(value):
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value

class CheckoutIn(BaseModel):
    plan_slug:str=Field(min_length=2,max_length=60)
    currency:str=Field(default="USD",pattern="^(USD|LKR)$")
    first_name:str=Field(min_length=1,max_length=80)
    last_name:str=Field(min_length=1,max_length=80)
    phone:str=Field(min_length=7,max_length=30)
    address:str=Field(min_length=3,max_length=180)
    city:str=Field(min_length=2,max_length=80)
    country:str=Field(default="Sri Lanka",min_length=2,max_length=80)

def seed_plans(db):
    defaults=[
      ("basic-scan","Basic","Automated Web & TLS VA baseline: IP/CMS detection, SSL/TLS expiry, HTTPS redirect and security headers",1499,"USD","scan",
       {"ip_and_cms_detection":True,"tls_certificate_audit":True,"http_security_headers":True,"https_redirect_check":True}),
      ("standard-scan","Standard","Deep automated Web & DNS VA: everything in Basic plus cookie/CORS audit, SPF/DMARC DNS check and sensitive path exposure",2999,"USD","scan",
       {"ip_and_cms_detection":True,"tls_certificate_audit":True,"http_security_headers":True,"cookie_and_cors_audit":True,"dns_spf_dmarc_audit":True,"sensitive_path_exposure":True}),
      ("advanced-scan","Advanced","Full automated Infrastructure & Web VA: everything in Standard plus TCP port/banner scan, TLS cipher audit and full JSON evidence",4999,"USD","scan",
       {"ip_and_cms_detection":True,"tls_certificate_audit":True,"cookie_and_cors_audit":True,"dns_spf_dmarc_audit":True,"sensitive_path_exposure":True,"tcp_port_service_scan":True,"tls_cipher_audit":True,"full_evidence_export":True})
    ]
    for slug,name,desc,amount,currency,interval,features in defaults:
        existing=db.query(Plan).filter(Plan.slug==slug).first()
        if not existing:
            db.add(Plan(slug=slug,name=name,description=desc,amount_minor=amount,currency=currency,interval=interval,features=features,active=True))
        else:
            existing.name=name
            existing.description=desc
            existing.amount_minor=amount
            existing.interval=interval
            existing.features=features
            existing.active=True
    for old_slug in ("free","basic-monitoring","advanced-security"):
        old_plan=db.query(Plan).filter(Plan.slug==old_slug).first()
        if old_plan:
            old_plan.active=False
    db.commit()

@router.get("/plans")
def list_plans(db:Session=Depends(get_db)):
    rows=db.query(Plan).filter(Plan.active.is_(True)).order_by(Plan.amount_minor.asc()).all()
    return [{"slug":p.slug,"name":p.name,"description":p.description,"amount_minor":p.amount_minor,
        "currency":p.currency,"interval":p.interval,"features":p.features} for p in rows]

@router.get("/subscription")
def subscription(db:Session=Depends(get_db),org_id:str=Depends(get_org)):
    rows=db.query(Subscription,Plan).join(Plan,Plan.id==Subscription.plan_id).filter(
        Subscription.org_id==org_id).order_by(Subscription.created_at.desc()).limit(5).all()
    return [{"id":s.id,"plan":p.slug,"plan_name":p.name,"status":s.status,
        "current_period_start":s.current_period_start,"current_period_end":s.current_period_end,
        "next_billing_date":s.next_billing_date,"recurrence":s.recurrence,
        "cancel_at_period_end":s.cancel_at_period_end,"features":p.features} for s,p in rows]

def _billing_admin(db,user,org_id):
    from app.models import Membership
    member=db.query(Membership).filter(Membership.org_id==org_id,Membership.user_id==user.id).first()
    if not member or member.role not in ("owner","admin"):
        raise HTTPException(403,"Organization owner or administrator required.")

@router.post("/subscription/{subscription_id}/cancel")
def cancel_subscription(subscription_id:str,db:Session=Depends(get_db),
        user:User=Depends(get_user),org_id:str=Depends(get_org)):
    _billing_admin(db,user,org_id)
    sub=db.query(Subscription).filter(Subscription.id==subscription_id,Subscription.org_id==org_id).first()
    if not sub: raise HTTPException(404,"Subscription not found.")
    if sub.status not in ("active","past_due") or not sub.provider_subscription_id:
        raise HTTPException(409,"This subscription cannot be cancelled through PayHere.")
    try:
        from app.payhere_manager import manage_subscription
        result=manage_subscription("cancel",sub.provider_subscription_id)
    except Exception as exc:
        raise HTTPException(502,f"PayHere cancellation failed: {type(exc).__name__}")
    sub.cancel_at_period_end=True
    sub.next_billing_date=None
    record_audit(db,org_id=org_id,actor_id=user.id,action="billing.subscription_cancel_requested",
        resource_type="subscription",resource_id=sub.id,details={"provider":"payhere"})
    db.commit()
    return {"ok":True,"cancel_at_period_end":True,"provider_message":result.get("msg","Cancelled"),
        "current_period_end":sub.current_period_end}

@router.post("/subscription/{subscription_id}/retry")
def retry_subscription(subscription_id:str,db:Session=Depends(get_db),
        user:User=Depends(get_user),org_id:str=Depends(get_org)):
    _billing_admin(db,user,org_id)
    sub=db.query(Subscription).filter(Subscription.id==subscription_id,Subscription.org_id==org_id).first()
    if not sub: raise HTTPException(404,"Subscription not found.")
    if sub.status!="past_due" or not sub.provider_subscription_id:
        raise HTTPException(409,"Only a PayHere subscription in past-due state can be retried.")
    try:
        from app.payhere_manager import manage_subscription
        result=manage_subscription("retry",sub.provider_subscription_id)
    except Exception as exc:
        raise HTTPException(502,f"PayHere retry failed: {type(exc).__name__}")
    record_audit(db,org_id=org_id,actor_id=user.id,action="billing.subscription_retry_requested",
        resource_type="subscription",resource_id=sub.id,details={"provider":"payhere"})
    db.commit()
    return {"ok":True,"provider_message":result.get("msg","Retry requested"),
        "status":"awaiting_verified_payment_callback"}

@router.get("/invoices")
def invoices(db:Session=Depends(get_db),org_id:str=Depends(get_org)):
    rows=db.query(Invoice).filter(Invoice.org_id==org_id).order_by(Invoice.issued_at.desc()).limit(100).all()
    return [{"invoice_number":i.invoice_number,"payment_id":i.payment_id,
        "total_minor":i.total_minor,"currency":i.currency,"status":i.status,
        "issued_at":i.issued_at,"paid_at":i.paid_at} for i in rows]

@router.get("/payments")
def payments(db:Session=Depends(get_db),org_id:str=Depends(get_org)):
    rows=db.query(Payment).filter(Payment.org_id==org_id).order_by(Payment.created_at.desc()).limit(100).all()
    return [{"order_id":p.order_id,"amount_minor":p.amount_minor,"currency":p.currency,
        "provider":p.provider,"status":p.status,"paid_at":p.paid_at,"created_at":p.created_at} for p in rows]

@router.post("/checkout")
def create_checkout(payload:CheckoutIn,db:Session=Depends(get_db),user:User=Depends(get_user),org_id:str=Depends(get_org)):
    if not settings.payhere_merchant_id or not settings.payhere_merchant_secret:
        raise HTTPException(503,"PayHere is not configured. Add merchant credentials in server environment.")
    from app.models import Membership
    member=db.query(Membership).filter(Membership.org_id==org_id,Membership.user_id==user.id).first()
    if not member or member.role not in ("owner","admin"):
        raise HTTPException(403,"Organization owner or administrator required to change billing.")
    plan=db.query(Plan).filter(Plan.slug==payload.plan_slug,Plan.active.is_(True)).first()
    if not plan: raise HTTPException(404,"Plan not found.")
    if payload.currency!=plan.currency:
        raise HTTPException(422,f"This plan is priced in {plan.currency}.")
    order_id="CSH-"+uuid.uuid4().hex[:20].upper()
    sub=Subscription(org_id=org_id,plan_id=plan.id,provider="payhere",status="pending",recurrence="1 Month")
    db.add(sub); db.flush()
    payment=Payment(org_id=org_id,subscription_id=sub.id,order_id=order_id,provider="payhere",
        amount_minor=plan.amount_minor,currency=plan.currency,status="pending")
    db.add(payment); db.flush()
    amount=money(plan.amount_minor,plan.currency)
    base=settings.public_base_url.rstrip("/")
    fields={
      "merchant_id":settings.payhere_merchant_id,
      "return_url":base+"/payment-return.html",
      "cancel_url":base+"/payment-cancel.html",
      "notify_url":base+"/api/billing/webhooks/payhere",
      "first_name":payload.first_name,"last_name":payload.last_name,"email":user.email,
      "phone":payload.phone,"address":payload.address,"city":payload.city,"country":payload.country,
      "order_id":order_id,"items":plan.name,"currency":plan.currency,"amount":amount,
      "recurrence":"1 Month","duration":"Forever",
      "hash":payhere_checkout_hash(settings.payhere_merchant_id,order_id,amount,plan.currency,settings.payhere_merchant_secret)
    }
    record_audit(db,org_id=org_id,actor_id=user.id,action="billing.checkout_created",
        resource_type="payment",resource_id=payment.id,details={"plan":plan.slug,"order_id":order_id})
    db.commit()
    return {"provider":"payhere","action_url":checkout_url(),"fields":fields,
        "order_id":order_id,"status":"pending","notice":"Subscription activates only after a verified PayHere server callback."}


@router.post("/webhooks/payhere")
async def payhere_webhook(request:Request,db:Session=Depends(get_db)):
    if not settings.payhere_merchant_id or not settings.payhere_merchant_secret:
        raise HTTPException(503,"Payment gateway is not configured.")
    data=dict(await request.form())
    if not verify_payhere_notification(data,settings.payhere_merchant_secret,settings.payhere_merchant_id):
        raise HTTPException(400,"Invalid PayHere signature.")
    callback_order=str(data.get("order_id",""))
    provider_payment_id=str(data.get("payment_id","")) or None
    provider_subscription_id=str(data.get("subscription_id","")) or None
    try:
        incoming_minor=amount_to_minor(str(data["payhere_amount"]),str(data["payhere_currency"]).upper())
    except Exception:
        raise HTTPException(400,"Invalid amount.")
    currency=str(data.get("payhere_currency","")).upper()
    status_code=str(data.get("status_code",""))
    message_type=str(data.get("message_type",""))
    recurring=str(data.get("recurring","0"))=="1"
    now=datetime.now(timezone.utc)

    base_payment=db.query(Payment).filter(Payment.order_id==callback_order).first()
    if not base_payment and provider_subscription_id:
        sub_match=db.query(Subscription).filter(
            Subscription.provider_subscription_id==provider_subscription_id).first()
        if sub_match:
            base_payment=db.query(Payment).filter(Payment.subscription_id==sub_match.id).order_by(
                Payment.created_at.asc()).first()
    if not base_payment:
        raise HTTPException(404,"Payment order or recurring subscription not found.")
    if incoming_minor!=base_payment.amount_minor or currency!=base_payment.currency:
        raise HTTPException(400,"Payment amount or currency mismatch.")

    sub=db.query(Subscription).filter(Subscription.id==base_payment.subscription_id,
        Subscription.org_id==base_payment.org_id).first() if base_payment.subscription_id else None
    if provider_subscription_id and sub:
        if sub.provider_subscription_id and sub.provider_subscription_id!=provider_subscription_id:
            raise HTTPException(400,"PayHere subscription identifier mismatch.")
        sub.provider_subscription_id=provider_subscription_id

    if status_code=="2" and sub:
        if not recurring:
            raise HTTPException(400,"PayHere did not confirm a recurring subscription.")
        if str(data.get("item_recurrence",""))!=str(sub.recurrence or "1 Month"):
            raise HTTPException(400,"PayHere recurrence does not match the purchased plan.")
        if str(data.get("item_duration",""))!="Forever":
            raise HTTPException(400,"PayHere recurring duration does not match the subscription terms.")

    if sub and (message_type=="RECURRING_STOPPED" or str(data.get("item_rec_status",""))=="-1"):
        sub.cancel_at_period_end=True
        sub.next_billing_date=None
        sub.next_billing_date=None
        period_end=_aware_utc(sub.current_period_end)
        if not period_end or period_end<=now:
            sub.status="cancelled"
        record_audit(db,org_id=sub.org_id,action="billing.recurring_stopped",
            resource_type="subscription",resource_id=sub.id,details={"provider":"payhere"})
        db.commit()
        return {"ok":True,"subscription_status":sub.status,"cancel_at_period_end":True}

    existing_payment=None
    if provider_payment_id:
        existing_payment=db.query(Payment).filter(Payment.provider_payment_id==provider_payment_id).first()
    if existing_payment and status_code=="-3":
        existing_payment.status="chargeback"
        sub_for_chargeback=db.query(Subscription).filter(Subscription.id==existing_payment.subscription_id,
            Subscription.org_id==existing_payment.org_id).first() if existing_payment.subscription_id else None
        if sub_for_chargeback: sub_for_chargeback.status="past_due"
        inv=db.query(Invoice).filter(Invoice.payment_id==existing_payment.id).first()
        if inv: inv.status="chargeback"
        db.commit()
        return {"ok":True,"status":"chargeback","subscription_status":sub_for_chargeback.status if sub_for_chargeback else None}
    if existing_payment and existing_payment.status=="paid":
        return {"ok":True,"idempotent":True,"status":"paid"}

    if existing_payment:
        payment=existing_payment
    elif base_payment.status in ("paid","failed","cancelled") and recurring and status_code in ("2","-2"):
        suffix=hashlib.sha256((provider_payment_id or uuid.uuid4().hex).encode()).hexdigest()[:24]
        internal_order=(callback_order[:45]+"-R"+suffix)[:80]
        payment=Payment(org_id=base_payment.org_id,subscription_id=base_payment.subscription_id,
            order_id=internal_order,provider="payhere",provider_payment_id=provider_payment_id,
            amount_minor=base_payment.amount_minor,currency=base_payment.currency,status="pending")
        db.add(payment); db.flush()
    else:
        payment=base_payment

    payment.payload={"status_code":status_code,"message_type":message_type,
        "recurring":recurring,"item_recurrence":data.get("item_recurrence"),
        "item_duration":data.get("item_duration"),"item_rec_status":data.get("item_rec_status"),
        "item_rec_date_next":data.get("item_rec_date_next"),
        "method":data.get("method",""),"status_message":data.get("status_message",""),
        "payment_id":provider_payment_id}
    payment.provider_payment_id=provider_payment_id

    if status_code=="2":
        payment.status="paid"; payment.paid_at=now
        if sub:
            sub.status="active"; sub.current_period_start=now
            # Keep the recurrence selected by the server-side plan; callback fields are validated above.
            sub.recurrence=sub.recurrence or "1 Month"
            next_date=str(data.get("item_rec_date_next") or "")
            if next_date:
                try:
                    from datetime import date,datetime as dt,time as dtime
                    parsed=date.fromisoformat(next_date)
                    sub.next_billing_date=dt.combine(parsed,dtime.min,tzinfo=timezone.utc)
                    sub.current_period_end=dt.combine(parsed+timedelta(days=1),dtime.min,tzinfo=timezone.utc)
                except ValueError:
                    sub.next_billing_date=None
            if not sub.current_period_end:
                sub.current_period_end=now+timedelta(days=30)
            rec_status=str(data.get("item_rec_status","0"))
            if message_type=="RECURRING_STOPPED" or rec_status=="-1":
                sub.cancel_at_period_end=True
                if not sub.current_period_end or sub.current_period_end<=now:
                    sub.status="cancelled"
            elif message_type=="RECURRING_COMPLETE" or rec_status=="1":
                sub.status="completed"
        if not db.query(Invoice).filter(Invoice.payment_id==payment.id).first():
            db.add(Invoice(org_id=payment.org_id,payment_id=payment.id,
                invoice_number="CSH-"+payment.order_id[-12:],total_minor=payment.amount_minor,
                currency=payment.currency,status="paid",paid_at=now))
        if sub:
            from app.enterprise_models import MonitoringConfig
            from app.models import Asset
            plan=db.query(Plan).filter(Plan.id==sub.plan_id).first()
            if plan and (plan.features or {}).get("monitoring"):
                for asset in db.query(Asset).filter(Asset.org_id==payment.org_id,Asset.status=="verified").all():
                    cfg=db.query(MonitoringConfig).filter(MonitoringConfig.org_id==payment.org_id,
                        MonitoringConfig.asset_id==asset.id).first()
                    if not cfg: db.add(MonitoringConfig(org_id=payment.org_id,asset_id=asset.id,interval_minutes=15,enabled=True))
        record_audit(db,org_id=payment.org_id,action="billing.payment_verified",
            resource_type="payment",resource_id=payment.id,details={"provider":"payhere","recurring":recurring})
    elif status_code=="0":
        payment.status="pending"
    elif status_code=="-1":
        if sub and (message_type=="RECURRING_STOPPED" or str(data.get("item_rec_status",""))=="-1"):
            sub.cancel_at_period_end=True
            if not sub.current_period_end or sub.current_period_end<=now:
                sub.status="cancelled"
        else:
            payment.status="cancelled"
    elif status_code=="-2":
        payment.status="failed"
        if sub and message_type in ("AUTHORIZATION_FAILED","RECURRING_INSTALLMENT_FAILED"):
            sub.status="past_due"
    elif status_code=="-3":
        payment.status="chargeback"
        if sub: sub.status="past_due"
        invoice=db.query(Invoice).filter(Invoice.payment_id==payment.id).first()
        if invoice: invoice.status="chargeback"
    else:
        payment.status="unknown"

    db.commit()
    return {"ok":True,"status":payment.status,"subscription_status":sub.status if sub else None}


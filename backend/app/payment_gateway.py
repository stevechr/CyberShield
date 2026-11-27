import hashlib, hmac
from decimal import Decimal, ROUND_HALF_UP
from app.config import settings

def currency_scale(currency: str) -> int:
    code=currency.upper()
    if code=="USD": return 100
    if code=="LKR": return 1
    raise ValueError("Unsupported currency.")

def money(amount_minor: int, currency: str="USD") -> str:
    if currency.upper()=="LKR":
        return str(int(amount_minor))
    return str((Decimal(amount_minor) / Decimal(currency_scale(currency))).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))

def amount_to_minor(amount: str, currency: str) -> int:
    value=Decimal(amount)
    scale=currency_scale(currency)
    scaled=value*scale
    if scaled != scaled.to_integral_value():
        raise ValueError("Amount precision is invalid for currency.")
    return int(scaled)

def payhere_checkout_hash(merchant_id: str, order_id: str, amount: str, currency: str, merchant_secret: str) -> str:
    secret_hash = hashlib.md5(merchant_secret.encode()).hexdigest().upper()
    raw = f"{merchant_id}{order_id}{amount}{currency}{secret_hash}"
    return hashlib.md5(raw.encode()).hexdigest().upper()

def verify_payhere_notification(data: dict, merchant_secret: str, expected_merchant_id: str) -> bool:
    try:
        merchant_id = str(data["merchant_id"])
        order_id = str(data["order_id"])
        amount = str(data["payhere_amount"])
        currency = str(data["payhere_currency"])
        status_code = str(data["status_code"])
        supplied = str(data["md5sig"]).upper()
        if not hmac.compare_digest(merchant_id, expected_merchant_id): return False
        secret_hash = hashlib.md5(merchant_secret.encode()).hexdigest().upper()
        raw = f"{merchant_id}{order_id}{amount}{currency}{status_code}{secret_hash}"
        expected = hashlib.md5(raw.encode()).hexdigest().upper()
        return hmac.compare_digest(expected, supplied)
    except (KeyError, TypeError, ValueError):
        return False

def checkout_url() -> str:
    return "https://sandbox.payhere.lk/pay/checkout" if settings.payhere_sandbox else "https://www.payhere.lk/pay/checkout"

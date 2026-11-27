from app.payment_gateway import payhere_checkout_hash,verify_payhere_notification

def test_payhere_checkout_hash_is_stable():
    assert payhere_checkout_hash("123","ORDER-1","24.99","USD","secret") == payhere_checkout_hash("123","ORDER-1","24.99","USD","secret")

def test_payhere_notification_signature_accepts_valid_payload():
    import hashlib
    merchant_id="123"; order_id="ORDER-1"; amount="24.99"; currency="USD"; status="2"; secret="secret"
    secret_hash=hashlib.md5(secret.encode()).hexdigest().upper()
    sig=hashlib.md5(f"{merchant_id}{order_id}{amount}{currency}{status}{secret_hash}".encode()).hexdigest().upper()
    payload={"merchant_id":merchant_id,"order_id":order_id,"payhere_amount":amount,
        "payhere_currency":currency,"status_code":status,"md5sig":sig}
    assert verify_payhere_notification(payload,secret,merchant_id)

def test_payhere_notification_signature_rejects_tampering():
    payload={"merchant_id":"123","order_id":"ORDER-1","payhere_amount":"24.99",
        "payhere_currency":"USD","status_code":"2","md5sig":"BAD"}
    assert not verify_payhere_notification(payload,"secret","123")

def test_currency_minor_unit_handling():
    from app.payment_gateway import money,amount_to_minor
    assert money(2499,"USD")=="24.99"
    assert money(2500,"LKR")=="2500"
    assert amount_to_minor("24.99","USD")==2499
    assert amount_to_minor("2500","LKR")==2500

"""
Desktop VA Tool API — OS Downloads (Windows/macOS/Linux), Single-Device License Binding,
Device Transfer, and Update Version Check.
"""
import hashlib
import hmac
import io
import json
import pathlib
import secrets
import uuid
import zipfile
from datetime import datetime, timezone
from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import text
from app.config import settings
from app.database import SessionLocal

router = APIRouter(prefix="/api/desktop", tags=["desktop-va-tool"])

DESKTOP_VERSION = "3.2.0"
DESKTOP_PRICE_MINOR = 4999
DESKTOP_DIR = pathlib.Path(__file__).resolve().parents[2] / "desktop"
DESKTOP_SCRIPT_PATH = DESKTOP_DIR / "shield_va_desktop.py"
DESKTOP_WIN_EXE_PATH = DESKTOP_DIR / "dist" / "CybersoftShieldVA.exe"
DESKTOP_LINUX_BIN_PATH = DESKTOP_DIR / "dist" / "CybersoftShieldVA-linux"
DESKTOP_MAC_ZIP_PATH = DESKTOP_DIR / "dist" / "CybersoftShieldVA-macos.zip"


class LicenseIssueIn(BaseModel):
    email: str = Field(min_length=5, max_length=320)


class LicenseActivateIn(BaseModel):
    license_key: str = Field(min_length=8, max_length=40)
    device_id: str = Field(min_length=8, max_length=128)
    device_name: str = Field(min_length=1, max_length=160)


class LicenseTransferIn(BaseModel):
    license_key: str = Field(min_length=8, max_length=40)
    email: str = Field(min_length=5, max_length=320)
    new_device_id: str = Field(min_length=8, max_length=128)
    new_device_name: str = Field(min_length=1, max_length=160)


def _sign_certificate(license_key: str, device_id: str, device_name: str, tier: str) -> dict:
    issued_at = datetime.now(timezone.utc).isoformat()
    payload = f"{license_key}|{device_id}|{tier}|{issued_at}"
    sig = hmac.new(settings.jwt_secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return {
        "license_key": license_key,
        "device_id": device_id,
        "device_name": device_name,
        "tier": tier,
        "issued_at": issued_at,
        "signature": sig,
    }


@router.get("/version")
def desktop_version():
    """Return latest desktop VA tool version & build hash for the in-app 'Check for Updates' button."""
    exe_sha = hashlib.sha256(DESKTOP_WIN_EXE_PATH.read_bytes()).hexdigest() if DESKTOP_WIN_EXE_PATH.exists() else None
    script_sha = hashlib.sha256(DESKTOP_SCRIPT_PATH.read_bytes()).hexdigest() if DESKTOP_SCRIPT_PATH.exists() else None
    return {
        "version": DESKTOP_VERSION,
        "released_at": "2026-11-28",
        "build_sha256": exe_sha,
        "script_sha256": script_sha,
        "download_urls": {
            "windows": "/api/desktop/download/windows",
            "macos": "/api/desktop/download/macos",
            "linux": "/api/desktop/download/linux",
            "script": "/api/desktop/download/script",
        },
        "notes": "v3.2.0: Redesigned slight-blue side-pane UI, fixed custom-port/LAN/ZIP scanning, synced Free Basic criteria with Web Free Scan, and one-click in-app self-update.",
        "platforms": ["windows", "macos", "linux"],
    }


@router.get("/download/{platform_name}")
def download_desktop_tool(platform_name: str):
    """Stream standalone Windows .exe, raw Python script, or macOS/Linux package for the Desktop VA tool."""
    plat = platform_name.lower().strip()
    if plat not in ("windows", "macos", "linux", "script"):
        raise HTTPException(404, "Supported platforms: windows, macos, linux, script.")
    if plat == "script":
        if not DESKTOP_SCRIPT_PATH.exists():
            raise HTTPException(500, "Desktop package source not found.")
        return FileResponse(DESKTOP_SCRIPT_PATH, media_type="text/x-python", filename="shield_va_desktop.py")
    if plat == "windows" and DESKTOP_WIN_EXE_PATH.exists():
        return FileResponse(
            DESKTOP_WIN_EXE_PATH,
            media_type="application/vnd.microsoft.portable-executable",
            filename=f"CybersoftShieldVA-{DESKTOP_VERSION}.exe",
        )
    if plat == "linux" and DESKTOP_LINUX_BIN_PATH.exists():
        return FileResponse(
            DESKTOP_LINUX_BIN_PATH,
            media_type="application/octet-stream",
            filename=f"CybersoftShieldVA-{DESKTOP_VERSION}-linux",
        )
    if plat == "macos" and DESKTOP_MAC_ZIP_PATH.exists():
        return FileResponse(
            DESKTOP_MAC_ZIP_PATH,
            media_type="application/zip",
            filename=f"CybersoftShieldVA-{DESKTOP_VERSION}-macos.zip",
        )
    if not DESKTOP_SCRIPT_PATH.exists():
        raise HTTPException(500, "Desktop package source not found.")

    script_bytes = DESKTOP_SCRIPT_PATH.read_bytes()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("shield_va_desktop.py", script_bytes)
        readme = (
            f"Cybersoft Shield Desktop VA Tool v{DESKTOP_VERSION} ({plat.upper()})\n"
            "=========================================================\n"
            "1. Ensure Python 3.9+ is installed (no external pip packages required).\n"
            "2. Run the launcher for your OS:\n"
            "   - Windows: double-click CybersoftShieldVA.bat\n"
            "   - macOS:   double-click CybersoftShieldVA.command\n"
            "   - Linux:   run ./cybersoft-shield-va.sh\n"
            "3. Works 100% offline once installed! Free Basic mode matches the Web Free Scan criteria\n"
            "   (TLS expiry & 14-day warning, HSTS/CSP/X-Frame-Options/X-Content-Type-Options/\n"
            "   Permissions-Policy/Referrer-Policy, and HTTP->HTTPS redirect) plus LAN/localhost.\n"
            "4. For Advanced scans (20-port LAN scan, ZIP/source audit), activate a single-device license key.\n"
        )
        zf.writestr("README.txt", readme)

        if plat == "windows":
            zf.writestr("CybersoftShieldVA.bat", "@echo off\r\npython \"%~dp0shield_va_desktop.py\"\r\nif errorlevel 1 pause\r\n")
        elif plat == "macos":
            info = zipfile.ZipInfo("CybersoftShieldVA.command")
            info.external_attr = 0o755 << 16
            zf.writestr(info, "#!/bin/bash\ncd \"$(dirname \"$0\")\"\npython3 shield_va_desktop.py\n")

            plist = (
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
                '<plist version="1.0"><dict>\n'
                '<key>CFBundleName</key><string>CybersoftShieldVA</string>\n'
                '<key>CFBundleDisplayName</key><string>Cybersoft Shield VA</string>\n'
                '<key>CFBundleIdentifier</key><string>com.cybersoftshield.desktopva</string>\n'
                f'<key>CFBundleVersion</key><string>{DESKTOP_VERSION}</string>\n'
                '<key>CFBundleExecutable</key><string>CybersoftShieldVA</string>\n'
                '<key>CFBundlePackageType</key><string>APPL</string>\n'
                '</dict></plist>\n'
            )
            zf.writestr("CybersoftShieldVA.app/Contents/Info.plist", plist)
            zf.writestr("CybersoftShieldVA.app/Contents/Resources/shield_va_desktop.py", script_bytes)
            app_exec = zipfile.ZipInfo("CybersoftShieldVA.app/Contents/MacOS/CybersoftShieldVA")
            app_exec.external_attr = 0o755 << 16
            zf.writestr(app_exec, "#!/bin/bash\nDIR=\"$(cd \"$(dirname \"$0\")/../Resources\" && pwd)\"\nexec python3 \"$DIR/shield_va_desktop.py\" \"$@\"\n")
        else:
            info = zipfile.ZipInfo("cybersoft-shield-va.sh")
            info.external_attr = 0o755 << 16
            zf.writestr(info, "#!/usr/bin/env bash\ncd \"$(dirname \"$0\")\"\nexec python3 shield_va_desktop.py \"$@\"\n")
            desktop_entry = (
                "[Desktop Entry]\n"
                "Type=Application\n"
                "Name=Cybersoft Shield VA\n"
                "Comment=Offline Web, LAN & Source Vulnerability Assessment\n"
                "Exec=bash -c 'cd \"$(dirname \"%k\")\" && python3 shield_va_desktop.py'\n"
                "Terminal=false\n"
                "Categories=Security;Network;\n"
            )
            zf.writestr("CybersoftShieldVA.desktop", desktop_entry)

    buf.seek(0)
    filename = f"cybersoft-shield-va-{plat}-{DESKTOP_VERSION}.zip"
    return StreamingResponse(
        buf,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/licenses/issue", status_code=201)
def issue_license(payload: LicenseIssueIn):
    """Issue a single-device Advanced Desktop VA license key."""
    if settings.app_env == "production":
        raise HTTPException(402, "Verified payment gateway transaction is required in production.")
    if "@" not in payload.email or "." not in payload.email.split("@")[-1]:
        raise HTTPException(422, "Enter a valid email address.")

    raw = secrets.token_hex(6).upper()
    license_key = f"CSVA-{raw[0:4]}-{raw[4:8]}-{raw[8:12]}"
    lid = str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    db = SessionLocal()
    try:
        db.execute(
            text(
                "INSERT INTO desktop_licenses (id, license_key, email, tier, amount_minor, currency, created_at) "
                "VALUES (:id, :lk, :em, 'advanced-desktop', :amt, 'USD', :ts)"
            ),
            {"id": lid, "lk": license_key, "em": payload.email.strip().lower(), "amt": DESKTOP_PRICE_MINOR, "ts": now},
        )
        db.commit()
    finally:
        db.close()

    return {
        "license_key": license_key,
        "email": payload.email.strip().lower(),
        "tier": "advanced-desktop",
        "amount_minor": DESKTOP_PRICE_MINOR,
        "currency": "USD",
        "max_devices": 1,
    }


@router.post("/licenses/activate")
def activate_license(payload: LicenseActivateIn):
    """Bind a license key to one device and return a signed offline certificate."""
    lk = payload.license_key.strip().upper()
    db = SessionLocal()
    try:
        row = db.execute(
            text("SELECT id, tier, device_id, device_name, certificate_json FROM desktop_licenses WHERE license_key=:lk"),
            {"lk": lk},
        ).fetchone()
        if not row:
            raise HTTPException(404, "License key not found.")
        lid, tier, bound_dev, bound_name, cert_json = row
        if bound_dev and bound_dev != payload.device_id:
            raise HTTPException(
                409,
                f"License is already bound to another device ({bound_name or bound_dev[:8]}). Use Device Transfer to move it to this PC.",
            )
        cert = json.loads(cert_json) if (bound_dev == payload.device_id and cert_json) else _sign_certificate(lk, payload.device_id, payload.device_name, tier)
        now = datetime.now(timezone.utc)
        db.execute(
            text("UPDATE desktop_licenses SET device_id=:did, device_name=:dn, certificate_json=:cj, activated_at=:ts WHERE id=:id"),
            {"did": payload.device_id, "dn": payload.device_name, "cj": json.dumps(cert), "ts": now, "id": lid},
        )
        db.commit()
        return {"activated": True, "certificate": cert}
    finally:
        db.close()


@router.post("/licenses/transfer")
def transfer_license(payload: LicenseTransferIn):
    """Transfer a single-device license from an old PC to a new PC (verified by license_key + email)."""
    lk = payload.license_key.strip().upper()
    em = payload.email.strip().lower()
    db = SessionLocal()
    try:
        row = db.execute(
            text("SELECT id, email, tier FROM desktop_licenses WHERE license_key=:lk"),
            {"lk": lk},
        ).fetchone()
        if not row:
            raise HTTPException(404, "License key not found.")
        lid, owner_email, tier = row
        if owner_email != em:
            raise HTTPException(403, "Email does not match the license owner.")
        cert = _sign_certificate(lk, payload.new_device_id, payload.new_device_name, tier)
        now = datetime.now(timezone.utc)
        db.execute(
            text("UPDATE desktop_licenses SET device_id=:did, device_name=:dn, certificate_json=:cj, activated_at=:ts WHERE id=:id"),
            {"did": payload.new_device_id, "dn": payload.new_device_name, "cj": json.dumps(cert), "ts": now, "id": lid},
        )
        db.commit()
        return {"transferred": True, "device_name": payload.new_device_name, "certificate": cert}
    finally:
        db.close()


@router.get("/licenses/status")
def license_status(license_key: str):
    lk = license_key.strip().upper()
    db = SessionLocal()
    try:
        row = db.execute(
            text("SELECT license_key, tier, device_name, activated_at FROM desktop_licenses WHERE license_key=:lk"),
            {"lk": lk},
        ).fetchone()
        if not row:
            raise HTTPException(404, "License key not found.")
        return {
            "license_key": row[0],
            "tier": row[1],
            "bound_device": row[2],
            "activated_at": row[3].isoformat() if hasattr(row[3], "isoformat") else row[3],
        }
    finally:
        db.close()

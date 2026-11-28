import os
import pathlib
import sys

ROOT_DIR = pathlib.Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT_DIR / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

if os.environ.get("VERCEL"):
    os.environ.setdefault("DATABASE_URL", "sqlite:////tmp/shield.db")
    os.environ.setdefault("ALLOWED_HOSTS", "localhost,127.0.0.1,*.vercel.app")
    os.environ.setdefault("PLATFORM_ADMIN_EMAILS", "stevechristopher96@gmail.com")
    os.environ.setdefault("JWT_SECRET", "vercel-runtime-change-me-in-env-vars-32bytes")
    os.environ.setdefault("MFA_ENCRYPTION_KEY", "iFW9lkIst9ukosU5odgxy0NtTrloFJF9tk7Td6zfqtk=")
    os.environ.setdefault("COOKIE_SECURE", "true")

from app.main import app  # noqa: E402
from app.database import Base, engine  # noqa: E402
from app.billing_api import seed_plans  # noqa: E402
from app.database import SessionLocal  # noqa: E402

Base.metadata.create_all(bind=engine)
_db = SessionLocal()
try:
    seed_plans(_db)
finally:
    _db.close()

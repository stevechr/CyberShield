"""Enterprise suite tables and account verification/MFA fields."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect
from app.models import Base
import app.enterprise_models

revision = "0002_enterprise_suite"
down_revision = "0001_initial"
branch_labels = None
depends_on = None

def upgrade():
    bind=op.get_bind()
    # Create newly introduced tables without replacing existing data.
    Base.metadata.create_all(bind=bind)
    columns={c["name"] for c in inspect(bind).get_columns("users")}
    additions=[
      ("mfa_enabled",sa.Boolean(),False),
      ("mfa_secret_ciphertext",sa.String(length=512),None),
      ("email_verified",sa.Boolean(),False),
      ("email_verification_token_hash",sa.String(length=64),None),
      ("email_verification_expires",sa.DateTime(timezone=True),None),
    ]
    for name,typ,default in additions:
        if name not in columns:
            if default is None:
                op.add_column("users",sa.Column(name,typ,nullable=True))
            else:
                op.add_column("users",sa.Column(name,typ,nullable=False,server_default=sa.false()))
    # Previous foundation accounts pre-date verification; retain access for those users.
    op.execute(sa.text("UPDATE users SET email_verified = true WHERE email_verified = false AND email_verification_token_hash IS NULL"))
    sub_columns={c["name"] for c in inspect(bind).get_columns("subscriptions")}
    for name,typ in [
        ("provider_subscription_id",sa.String(length=100)),
        ("recurrence",sa.String(length=30)),
        ("next_billing_date",sa.DateTime(timezone=True))
    ]:
        if name not in sub_columns:
            if name=="recurrence":
                op.add_column("subscriptions",sa.Column(name,typ,nullable=False,server_default="1 Month"))
            else:
                op.add_column("subscriptions",sa.Column(name,typ,nullable=True))

def downgrade():
    bind=op.get_bind()
    columns={c["name"] for c in inspect(bind).get_columns("users")}
    for name in ["email_verification_expires","email_verification_token_hash","email_verified","mfa_secret_ciphertext","mfa_enabled"]:
        if name in columns: op.drop_column("users",name)
    tables=set(inspect(bind).get_table_names())
    for table in ["compliance_assessments","leads","malware_assessments","discovered_assets","agents",
        "agent_enrollments","threat_records","incident_events","incidents","ticket_messages","tickets",
        "notifications","monitoring_configs","invoices","payments","subscriptions","plans"]:
        if table in tables: op.drop_table(table)

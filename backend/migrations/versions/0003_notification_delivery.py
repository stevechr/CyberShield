"""Add notification email delivery state."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision = "0003_notification_delivery"
down_revision = "0002_enterprise_suite"
branch_labels = None
depends_on = None

def upgrade():
    cols={c["name"] for c in inspect(op.get_bind()).get_columns("notifications")}
    if "email_sent_at" not in cols:
        op.add_column("notifications",sa.Column("email_sent_at",sa.DateTime(timezone=True),nullable=True))
    if "email_attempts" not in cols:
        op.add_column("notifications",sa.Column("email_attempts",sa.Integer(),nullable=False,server_default="0"))
    if "email_last_error" not in cols:
        op.add_column("notifications",sa.Column("email_last_error",sa.String(length=80),nullable=True))

def downgrade():
    cols={c["name"] for c in inspect(op.get_bind()).get_columns("notifications")}
    for name in ("email_last_error","email_attempts","email_sent_at"):
        if name in cols: op.drop_column("notifications",name)

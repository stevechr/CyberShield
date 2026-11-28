"""Add plan and expiry columns to website_monitors."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision = "0007_monitor_plans"
down_revision = "0006_website_monitors"
branch_labels = None
depends_on = None


def upgrade():
    cols = {c["name"] for c in inspect(op.get_bind()).get_columns("website_monitors")}
    if "plan_slug" not in cols:
        op.add_column("website_monitors", sa.Column("plan_slug", sa.String(32), nullable=False, server_default="monitor-1m"))
    if "amount_minor" not in cols:
        op.add_column("website_monitors", sa.Column("amount_minor", sa.Integer(), nullable=False, server_default="1900"))
    if "currency" not in cols:
        op.add_column("website_monitors", sa.Column("currency", sa.String(8), nullable=False, server_default="USD"))
    if "expires_at" not in cols:
        op.add_column("website_monitors", sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True))


def downgrade():
    cols = {c["name"] for c in inspect(op.get_bind()).get_columns("website_monitors")}
    for name in ("expires_at", "currency", "amount_minor", "plan_slug"):
        if name in cols:
            op.drop_column("website_monitors", name)

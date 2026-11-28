"""Add free VA scan usage tracking table."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision = "0005_free_va_scan"
down_revision = "0004_finding_lifecycle"
branch_labels = None
depends_on = None

def upgrade():
    tables = inspect(op.get_bind()).get_table_names()
    if "free_va_scan_usage" not in tables:
        op.create_table(
            "free_va_scan_usage",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("org_id", sa.String(36), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True),
            sa.Column("hostname", sa.String(253), nullable=False),
            sa.Column("month_key", sa.String(7), nullable=False),   # e.g. "2026-11"
            sa.Column("scanned_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("result", sa.JSON(), nullable=True),
        )
        op.create_index("ix_free_va_usage_org_month", "free_va_scan_usage", ["org_id", "month_key"])

def downgrade():
    tables = inspect(op.get_bind()).get_table_names()
    if "free_va_scan_usage" in tables:
        op.drop_index("ix_free_va_usage_org_month", table_name="free_va_scan_usage")
        op.drop_table("free_va_scan_usage")

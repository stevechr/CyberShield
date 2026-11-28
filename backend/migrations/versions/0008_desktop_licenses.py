"""Add desktop_licenses table for single-device bound VA licenses."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision = "0008_desktop_licenses"
down_revision = "0007_monitor_plans"
branch_labels = None
depends_on = None


def upgrade():
    tables = inspect(op.get_bind()).get_table_names()
    if "desktop_licenses" not in tables:
        op.create_table(
            "desktop_licenses",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("license_key", sa.String(40), nullable=False, unique=True, index=True),
            sa.Column("email", sa.String(320), nullable=False, index=True),
            sa.Column("tier", sa.String(32), nullable=False, server_default="advanced-desktop"),
            sa.Column("amount_minor", sa.Integer(), nullable=False, server_default="4999"),
            sa.Column("currency", sa.String(8), nullable=False, server_default="USD"),
            sa.Column("device_id", sa.String(128), nullable=True),
            sa.Column("device_name", sa.String(160), nullable=True),
            sa.Column("certificate_json", sa.Text(), nullable=True),
            sa.Column("activated_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )


def downgrade():
    tables = inspect(op.get_bind()).get_table_names()
    if "desktop_licenses" in tables:
        op.drop_table("desktop_licenses")

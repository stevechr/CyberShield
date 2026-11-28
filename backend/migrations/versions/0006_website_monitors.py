"""Add 24/7 website monitors and alert events tables."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision = "0006_website_monitors"
down_revision = "0005_free_va_scan"
branch_labels = None
depends_on = None


def upgrade():
    tables = inspect(op.get_bind()).get_table_names()
    if "website_monitors" not in tables:
        op.create_table(
            "website_monitors",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("hostname", sa.String(253), nullable=False, index=True),
            sa.Column("target_url", sa.String(500), nullable=False),
            sa.Column("email", sa.String(320), nullable=False, index=True),
            sa.Column("interval_minutes", sa.Integer(), nullable=False, server_default="5"),
            sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("1")),
            sa.Column("last_status", sa.String(24), nullable=False, server_default="pending"),
            sa.Column("last_status_code", sa.Integer(), nullable=True),
            sa.Column("baseline_title", sa.String(200), nullable=True),
            sa.Column("baseline_hash", sa.String(64), nullable=True),
            sa.Column("last_hash", sa.String(64), nullable=True),
            sa.Column("last_alert_reason", sa.String(240), nullable=True),
            sa.Column("last_checked_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )
    if "website_monitor_events" not in tables:
        op.create_table(
            "website_monitor_events",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("monitor_id", sa.String(36), sa.ForeignKey("website_monitors.id", ondelete="CASCADE"), nullable=False, index=True),
            sa.Column("status", sa.String(24), nullable=False),
            sa.Column("status_code", sa.Integer(), nullable=True),
            sa.Column("latency_ms", sa.Integer(), nullable=True),
            sa.Column("changed", sa.Boolean(), nullable=False, server_default=sa.text("0")),
            sa.Column("suspicious", sa.Boolean(), nullable=False, server_default=sa.text("0")),
            sa.Column("details", sa.String(500), nullable=True),
            sa.Column("email_sent", sa.Boolean(), nullable=False, server_default=sa.text("0")),
            sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
        )


def downgrade():
    tables = inspect(op.get_bind()).get_table_names()
    if "website_monitor_events" in tables:
        op.drop_table("website_monitor_events")
    if "website_monitors" in tables:
        op.drop_table("website_monitors")

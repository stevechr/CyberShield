"""Add finding lifecycle tracking."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision = "0004_finding_lifecycle"
down_revision = "0003_notification_delivery"
branch_labels = None
depends_on = None

def upgrade():
    cols={c["name"] for c in inspect(op.get_bind()).get_columns("findings")}
    if "first_seen_at" not in cols:
        op.add_column("findings",sa.Column("first_seen_at",sa.DateTime(timezone=True),nullable=True))
    if "last_seen_at" not in cols:
        op.add_column("findings",sa.Column("last_seen_at",sa.DateTime(timezone=True),nullable=True))
    if "occurrences" not in cols:
        op.add_column("findings",sa.Column("occurrences",sa.Integer(),nullable=False,server_default="1"))
    op.execute(sa.text("UPDATE findings SET first_seen_at=created_at WHERE first_seen_at IS NULL"))
    op.execute(sa.text("UPDATE findings SET last_seen_at=created_at WHERE last_seen_at IS NULL"))

def downgrade():
    cols={c["name"] for c in inspect(op.get_bind()).get_columns("findings")}
    for name in ("occurrences","last_seen_at","first_seen_at"):
        if name in cols: op.drop_column("findings",name)

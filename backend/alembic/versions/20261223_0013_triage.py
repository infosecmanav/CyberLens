"""Saved triage records, analyst decisions and optional workspace sharing."""

from alembic import op
import sqlalchemy as sa

revision = "20261223_0013"
down_revision = "20261027_0012"
branch_labels = None
depends_on = None


def stamps():
    return [
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
    ]


def upgrade() -> None:
    op.add_column(
        "users",
        sa.Column("workspace_member", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.create_table(
        "triage_tickets",
        *stamps(),
        sa.Column("owner_id", sa.Uuid(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("shared", sa.Boolean(), nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("mode", sa.String(16), nullable=False),
        sa.Column("title", sa.String(160), nullable=False),
        sa.Column("priority", sa.String(4), nullable=False),
        sa.Column("reference", sa.String(80), nullable=False),
        sa.Column("original", sa.Text(), nullable=False),
        sa.Column("assessment", sa.JSON(), nullable=False),
        sa.Column("decision", sa.String(32), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.UniqueConstraint("owner_id", "fingerprint"),
    )
    op.create_table(
        "triage_events",
        *stamps(),
        sa.Column("ticket_id", sa.Uuid(), sa.ForeignKey("triage_tickets.id"), nullable=False),
        sa.Column("actor_id", sa.Uuid(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("action", sa.String(48), nullable=False),
        sa.Column("note", sa.Text(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("snapshot", sa.JSON()),
        sa.UniqueConstraint("ticket_id", "revision"),
    )


def downgrade() -> None:
    op.drop_table("triage_events")
    op.drop_table("triage_tickets")
    op.drop_column("users", "workspace_member")

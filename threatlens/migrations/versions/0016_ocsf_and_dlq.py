"""OCSF event envelope and parse dead-letter queue (Phase 1.2-1.3).

Revision ID: 0016
Revises: 0015
Create Date: 2026-12-23 13:20:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0016"
down_revision: str | None = "0015"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_JSON = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")
_BIGID = sa.BigInteger().with_variant(sa.Integer(), "sqlite")
_TLP = "tlp IN ('TLP:CLEAR','TLP:GREEN','TLP:AMBER','TLP:AMBER+STRICT','TLP:RED')"


def upgrade() -> None:
    op.create_table(
        "ocsf_events",
        sa.Column("id", _BIGID, nullable=False),
        sa.Column("org_id", sa.String(length=64), nullable=False),
        sa.Column("event_uid", sa.String(length=64), nullable=False),
        sa.Column("class_uid", sa.Integer(), nullable=False),
        sa.Column("category_uid", sa.Integer(), nullable=False),
        sa.Column("activity_id", sa.Integer(), nullable=False),
        sa.Column("severity_id", sa.Integer(), nullable=False),
        sa.Column("event_ts", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ingest_ts", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source", sa.String(length=64), nullable=False),
        sa.Column("tlp", sa.String(length=20), nullable=False),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("payload", _JSON, nullable=False),
        sa.Column("raw_ref", sa.Text(), nullable=True),
        sa.Column("raw_sha256", sa.String(length=64), nullable=False),
        sa.CheckConstraint("class_uid > 0", name=op.f("ck_ocsf_events_class_uid_pos")),
        sa.CheckConstraint(
            "category_uid BETWEEN 1 AND 8", name=op.f("ck_ocsf_events_category_uid_range")
        ),
        sa.CheckConstraint("severity_id BETWEEN 0 AND 6", name=op.f("ck_ocsf_events_severity_id_range")),
        sa.CheckConstraint(_TLP, name=op.f("ck_ocsf_events_tlp")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_ocsf_events")),
        sa.UniqueConstraint("event_uid", name=op.f("uq_ocsf_events_event_uid")),
    )
    op.create_index("ix_ocsf_events_class_sev_ts", "ocsf_events", ["class_uid", "severity_id", "event_ts"])
    op.create_index("ix_ocsf_events_org_event_ts", "ocsf_events", ["org_id", "event_ts", "id"])
    op.create_index("ix_ocsf_events_raw_sha256", "ocsf_events", ["raw_sha256"])
    op.create_index("ix_ocsf_events_source_ingest", "ocsf_events", ["source", "ingest_ts"])
    op.create_index("ix_ocsf_events_tlp_event_ts", "ocsf_events", ["tlp", "event_ts"])

    op.create_table(
        "ingest_dlq",
        sa.Column("id", _BIGID, nullable=False),
        sa.Column("org_id", sa.String(length=64), nullable=False),
        sa.Column("source", sa.String(length=64), nullable=False),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("reason", sa.String(length=120), nullable=False),
        sa.Column("detail", sa.Text(), nullable=False),
        sa.Column("raw_payload", sa.Text(), nullable=False),
        sa.Column("raw_sha256", sa.String(length=64), nullable=False),
        sa.Column("retry_count", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.CheckConstraint("retry_count >= 0", name=op.f("ck_ingest_dlq_retry_non_neg")),
        sa.CheckConstraint(
            "status IN ('open','replayed','discarded')", name=op.f("ck_ingest_dlq_status")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_ingest_dlq")),
    )
    op.create_index("ix_ingest_dlq_source_received", "ingest_dlq", ["source", "received_at"])
    op.create_index("ix_ingest_dlq_status_received", "ingest_dlq", ["status", "received_at"])


def downgrade() -> None:
    op.drop_index("ix_ingest_dlq_status_received", table_name="ingest_dlq")
    op.drop_index("ix_ingest_dlq_source_received", table_name="ingest_dlq")
    op.drop_table("ingest_dlq")
    op.drop_index("ix_ocsf_events_tlp_event_ts", table_name="ocsf_events")
    op.drop_index("ix_ocsf_events_source_ingest", table_name="ocsf_events")
    op.drop_index("ix_ocsf_events_raw_sha256", table_name="ocsf_events")
    op.drop_index("ix_ocsf_events_org_event_ts", table_name="ocsf_events")
    op.drop_index("ix_ocsf_events_class_sev_ts", table_name="ocsf_events")
    op.drop_table("ocsf_events")

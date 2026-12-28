"""Persisted unified SAST scan history, baselines, and CycloneDX SBOMs (Wave 1.1).

Revision ID: 0017
Revises: 0016
Create Date: 2026-12-28 11:36:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0017"
down_revision: str | None = "0016"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_JSON = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.create_table(
        "sast_scans",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("actor", sa.String(length=100), nullable=False),
        sa.Column("source", sa.String(length=500), nullable=False),
        sa.Column("source_kind", sa.String(length=16), nullable=False),
        sa.Column("selected_scanners", _JSON, nullable=False),
        sa.Column("scanners", _JSON, nullable=False),
        sa.Column("summary", _JSON, nullable=False),
        sa.Column("findings", _JSON, nullable=False),
        sa.Column("sbom", _JSON, nullable=True),
        sa.Column("sbom_components", sa.Integer(), nullable=False),
        sa.Column("is_baseline", sa.Boolean(), nullable=False),
        sa.Column("note", sa.String(length=300), nullable=False),
        sa.CheckConstraint("source_kind IN ('zip','git','current')", name=op.f("ck_sast_scans_source_kind")),
        sa.CheckConstraint("sbom_components >= 0", name=op.f("ck_sast_scans_sbom_components_non_neg")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_sast_scans")),
    )
    op.create_index("ix_sast_scans_created_at", "sast_scans", ["created_at"])
    op.create_index("ix_sast_scans_source_baseline", "sast_scans", ["source", "is_baseline", "created_at"])


def downgrade() -> None:
    op.drop_index("ix_sast_scans_source_baseline", table_name="sast_scans")
    op.drop_index("ix_sast_scans_created_at", table_name="sast_scans")
    op.drop_table("sast_scans")

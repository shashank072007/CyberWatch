"""Add durable scan assessment envelopes without altering existing records.

Revision ID: phase2_scan_assessment
Revises: 6a31d346c8ea
"""
from alembic import op
import sqlalchemy as sa

revision = "phase2_scan_assessment"
down_revision = "6a31d346c8ea"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if "scan_assessments" not in inspector.get_table_names():
        op.create_table(
            "scan_assessments",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("normalized_indicator", sa.String(length=512), nullable=False),
            sa.Column("risk_score", sa.Float(), nullable=True),
            sa.Column("risk_classification", sa.String(length=24), nullable=False, server_default="UNKNOWN"),
            sa.Column("algorithm_version", sa.String(length=64), nullable=False),
            sa.Column("risk_evidence", sa.Text(), nullable=False, server_default="{}"),
            sa.Column("url_features", sa.Text(), nullable=False, server_default="{}"),
            sa.Column("ml_prediction", sa.Text(), nullable=False, server_default="{}"),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.Column("domain_intelligence", sa.Text(), nullable=True),
            sa.Column("brand_findings", sa.Text(), nullable=False, server_default="[]"),
        )
        op.create_index("ix_scan_assessments_user_created", "scan_assessments", ["user_id", "created_at"])
    if "domain_intelligence" not in {column["name"] for column in sa.inspect(bind).get_columns("scan_assessments")}:
        op.add_column("scan_assessments", sa.Column("domain_intelligence", sa.Text(), nullable=True))
    if "brand_findings" not in {column["name"] for column in sa.inspect(bind).get_columns("scan_assessments")}:
        op.add_column("scan_assessments", sa.Column("brand_findings", sa.Text(), nullable=False, server_default="[]"))
    columns = {column["name"] for column in sa.inspect(bind).get_columns("url_analysis_results")}
    if "scan_assessment_id" not in columns:
        with op.batch_alter_table("url_analysis_results") as batch:
            batch.add_column(sa.Column("scan_assessment_id", sa.Integer(), nullable=True))
            batch.create_foreign_key(
                "fk_url_analysis_results_scan_assessment_id_scan_assessments",
                "scan_assessments", ["scan_assessment_id"], ["id"], ondelete="CASCADE",
            )
        op.create_index("ix_url_analysis_results_scan_assessment_id", "url_analysis_results", ["scan_assessment_id"])
    if "verified_brands" not in sa.inspect(bind).get_table_names():
        op.create_table(
            "verified_brands",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("brand_name", sa.String(length=120), nullable=False),
            sa.Column("official_domain", sa.String(length=253), nullable=False, unique=True),
            sa.Column("legitimate_domains", sa.Text(), nullable=False, server_default="[]"),
            sa.Column("category", sa.String(length=80), nullable=True),
            sa.Column("verification_source", sa.String(length=500), nullable=False),
            sa.Column("verified_at", sa.DateTime(), nullable=False),
            sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column("created_by", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        )
        op.create_index("ix_verified_brands_official_domain", "verified_brands", ["official_domain"])
        op.create_index("ix_verified_brands_active_name", "verified_brands", ["is_active", "brand_name"])


def downgrade() -> None:
    bind = op.get_bind()
    tables = set(sa.inspect(bind).get_table_names())
    if "url_analysis_results" in tables:
        columns = {column["name"] for column in sa.inspect(bind).get_columns("url_analysis_results")}
        if "scan_assessment_id" in columns:
            indexes = {index["name"] for index in sa.inspect(bind).get_indexes("url_analysis_results")}
            if "ix_url_analysis_results_scan_assessment_id" in indexes:
                op.drop_index("ix_url_analysis_results_scan_assessment_id", table_name="url_analysis_results")
            with op.batch_alter_table(
                "url_analysis_results",
                naming_convention={"fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s"},
            ) as batch:
                batch.drop_constraint("fk_url_analysis_results_scan_assessment_id_scan_assessments", type_="foreignkey")
                batch.drop_column("scan_assessment_id")
    if "scan_assessments" in tables:
        columns = {column["name"] for column in sa.inspect(bind).get_columns("scan_assessments")}
        if "brand_findings" in columns:
            op.drop_column("scan_assessments", "brand_findings")
        if "domain_intelligence" in columns:
            op.drop_column("scan_assessments", "domain_intelligence")
        op.drop_index("ix_scan_assessments_user_created", table_name="scan_assessments")
        op.drop_table("scan_assessments")
    if "verified_brands" in tables:
        op.drop_index("ix_verified_brands_active_name", table_name="verified_brands")
        op.drop_index("ix_verified_brands_official_domain", table_name="verified_brands")
        op.drop_table("verified_brands")

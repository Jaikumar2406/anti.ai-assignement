"""Initial DWIO schema.

Revision ID: 0001_initial
Revises:
Create Date: 2026-12-01
"""

import sqlalchemy as sa
from alembic import op

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "sources",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("type", sa.String(), nullable=False),
        sa.Column("reliability", sa.Float(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("interval_minutes", sa.Integer(), nullable=False),
        sa.Column("last_run_at", sa.DateTime(), nullable=True),
        sa.Column("config", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint("name", name="uq_sources_name"),
    )

    op.create_table(
        "collector_runs",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("source_id", sa.Integer(), sa.ForeignKey("sources.id"), nullable=False),
        sa.Column("started_at", sa.DateTime(), nullable=False),
        sa.Column("finished_at", sa.DateTime(), nullable=True),
        sa.Column("status", sa.String(), nullable=False),
        sa.Column("items_fetched", sa.Integer(), nullable=False),
        sa.Column("iocs_new", sa.Integer(), nullable=False),
        sa.Column("error", sa.Text(), nullable=True),
    )

    op.create_table(
        "raw_items",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("source_id", sa.Integer(), sa.ForeignKey("sources.id"), nullable=False),
        sa.Column("external_id", sa.String(), nullable=True),
        sa.Column("url", sa.String(), nullable=True),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("content_hash", sa.String(), nullable=False),
        sa.Column("fetched_at", sa.DateTime(), nullable=False),
        sa.Column("published_at", sa.DateTime(), nullable=True),
        sa.Column("processed", sa.Boolean(), nullable=False),
        sa.UniqueConstraint("source_id", "content_hash", name="uq_raw_items_source_hash"),
    )

    op.create_table(
        "iocs",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("type", sa.String(), nullable=False),
        sa.Column("value", sa.String(), nullable=False),
        sa.Column("threat_category", sa.String(), nullable=False),
        sa.Column("threat_actor", sa.String(), nullable=True),
        sa.Column("technique", sa.String(), nullable=True),
        sa.Column("context", sa.Text(), nullable=True),
        sa.Column("port", sa.Integer(), nullable=True),
        sa.Column("first_seen", sa.DateTime(), nullable=True),
        sa.Column("last_seen", sa.DateTime(), nullable=True),
        sa.Column("source_count", sa.Integer(), nullable=False),
        sa.Column("honeypot_hit_count", sa.Integer(), nullable=False),
        sa.Column("confidence", sa.Integer(), nullable=False),
        sa.Column("severity", sa.String(), nullable=False),
        sa.Column("status", sa.String(), nullable=False),
        sa.Column("score_breakdown", sa.JSON(), nullable=True),
        sa.Column("country", sa.String(), nullable=True),
        sa.Column("asn", sa.String(), nullable=True),
        sa.Column("org", sa.String(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint("type", "value", name="uq_iocs_type_value"),
    )
    op.create_index("idx_iocs_status", "iocs", ["status"])
    op.create_index("idx_iocs_confidence", "iocs", ["confidence"])

    op.create_table(
        "ioc_sightings",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("ioc_id", sa.Integer(), sa.ForeignKey("iocs.id"), nullable=False),
        sa.Column("source_id", sa.Integer(), sa.ForeignKey("sources.id"), nullable=False),
        sa.Column("raw_item_id", sa.Integer(), sa.ForeignKey("raw_items.id"), nullable=False),
        sa.Column("seen_at", sa.DateTime(), nullable=False),
        sa.Column("source_confidence", sa.Integer(), nullable=True),
        sa.Column("context", sa.Text(), nullable=True),
        sa.UniqueConstraint("ioc_id", "source_id", "raw_item_id", name="uq_ioc_sighting"),
    )

    op.create_table(
        "enrichments",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("ioc_id", sa.Integer(), sa.ForeignKey("iocs.id"), nullable=False),
        sa.Column("provider", sa.String(), nullable=False),
        sa.Column("verdict", sa.String(), nullable=False),
        sa.Column("provider_score", sa.Integer(), nullable=True),
        sa.Column("raw", sa.JSON(), nullable=True),
        sa.Column("fetched_at", sa.DateTime(), nullable=False),
        sa.Column("expires_at", sa.DateTime(), nullable=True),
    )
    op.create_index("idx_enr_ioc_provider", "enrichments", ["ioc_id", "provider"])

    op.create_table(
        "honeypots",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("external_id", sa.String(), nullable=False),
        sa.Column("name", sa.String(), nullable=True),
        sa.Column("protected_ip", sa.String(), nullable=True),
        sa.Column("config", sa.JSON(), nullable=True),
        sa.UniqueConstraint("external_id", name="uq_honeypots_external_id"),
    )

    op.create_table(
        "honeypot_events",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("external_id", sa.String(), nullable=True),
        sa.Column("honeypot_id", sa.Integer(), sa.ForeignKey("honeypots.id"), nullable=True),
        sa.Column("attacker_ip", sa.String(), nullable=False),
        sa.Column("port", sa.Integer(), nullable=True),
        sa.Column("protocol", sa.String(), nullable=True),
        sa.Column("attack_type", sa.String(), nullable=True),
        sa.Column("payload_summary", sa.Text(), nullable=True),
        sa.Column("occurred_at", sa.DateTime(), nullable=False),
        sa.Column("matched_ioc_id", sa.Integer(), sa.ForeignKey("iocs.id"), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
    )
    op.create_index("idx_he_ip", "honeypot_events", ["attacker_ip"])
    op.create_index("idx_he_time", "honeypot_events", ["occurred_at"])

    op.create_table(
        "alerts",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("ioc_id", sa.Integer(), sa.ForeignKey("iocs.id"), nullable=False),
        sa.Column("type", sa.String(), nullable=False),
        sa.Column("title", sa.String(), nullable=True),
        sa.Column("severity", sa.String(), nullable=True),
        sa.Column("confidence", sa.Integer(), nullable=True),
        sa.Column("status", sa.String(), nullable=False),
        sa.Column("summary", sa.JSON(), nullable=True),
        sa.Column("pushed_to_platform", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.Column("resolved_by", sa.String(), nullable=True),
        sa.Column("resolved_at", sa.DateTime(), nullable=True),
    )
    op.create_index("idx_alerts_status", "alerts", ["status"])

    op.create_table(
        "block_actions",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("alert_id", sa.Integer(), sa.ForeignKey("alerts.id"), nullable=True),
        sa.Column("ioc_id", sa.Integer(), sa.ForeignKey("iocs.id"), nullable=True),
        sa.Column("ip", sa.String(), nullable=False),
        sa.Column("action", sa.String(), nullable=False),
        sa.Column("approved_by", sa.String(), nullable=True),
        sa.Column("reason", sa.String(), nullable=True),
        sa.Column("platform_response", sa.JSON(), nullable=True),
        sa.Column("result", sa.String(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
    )

    op.create_table(
        "allowlist",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("cidr", sa.String(), nullable=False),
        sa.Column("reason", sa.String(), nullable=True),
        sa.Column("origin", sa.String(), nullable=False),
        sa.Column("created_by", sa.String(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint("cidr", name="uq_allowlist_cidr"),
    )

    op.create_table(
        "score_history",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("ioc_id", sa.Integer(), sa.ForeignKey("iocs.id"), nullable=False),
        sa.Column("confidence", sa.Integer(), nullable=True),
        sa.Column("severity", sa.String(), nullable=True),
        sa.Column("breakdown", sa.JSON(), nullable=True),
        sa.Column("computed_at", sa.DateTime(), nullable=False),
    )

    op.create_table(
        "settings",
        sa.Column("key", sa.String(), primary_key=True),
        sa.Column("value", sa.JSON(), nullable=True),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
    )

    op.create_table(
        "audit_log",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("actor", sa.String(), nullable=True),
        sa.Column("action", sa.String(), nullable=False),
        sa.Column("entity_type", sa.String(), nullable=True),
        sa.Column("entity_id", sa.String(), nullable=True),
        sa.Column("details", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("audit_log")
    op.drop_table("settings")
    op.drop_table("score_history")
    op.drop_table("allowlist")
    op.drop_table("block_actions")
    op.drop_index("idx_alerts_status", table_name="alerts")
    op.drop_table("alerts")
    op.drop_index("idx_he_time", table_name="honeypot_events")
    op.drop_index("idx_he_ip", table_name="honeypot_events")
    op.drop_table("honeypot_events")
    op.drop_table("honeypots")
    op.drop_index("idx_enr_ioc_provider", table_name="enrichments")
    op.drop_table("enrichments")
    op.drop_table("ioc_sightings")
    op.drop_index("idx_iocs_confidence", table_name="iocs")
    op.drop_index("idx_iocs_status", table_name="iocs")
    op.drop_table("iocs")
    op.drop_table("raw_items")
    op.drop_table("collector_runs")
    op.drop_table("sources")

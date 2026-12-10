import sqlalchemy as sa
from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def id_and_timestamps() -> list[sa.Column]:
    return [
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
    ]


def link_table(name: str, *links: tuple[str, str]) -> None:
    op.create_table(
        name,
        *(
            sa.Column(
                column,
                sa.Uuid(),
                sa.ForeignKey(f"{target}.id", ondelete="CASCADE"),
                primary_key=True,
            )
            for column, target in links
        ),
    )


def upgrade() -> None:
    op.create_table(
        "users",
        *id_and_timestamps(),
        sa.Column("email", sa.String(255), nullable=False),
        sa.Column("password_hash", sa.String(255), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
    )
    op.create_index("ix_users_email", "users", ["email"], unique=True)
    for table, size in (("roles", 100), ("permissions", 100)):
        op.create_table(
            table,
            *id_and_timestamps(),
            sa.Column("name", sa.String(size), nullable=False),
            sa.Column("description", sa.String(255), nullable=True),
        )
        op.create_index(f"ix_{table}_name", table, ["name"], unique=True)
    link_table("user_roles", ("user_id", "users"), ("role_id", "roles"))
    link_table("role_permissions", ("role_id", "roles"), ("permission_id", "permissions"))
    op.create_table(
        "refresh_tokens",
        *id_and_timestamps(),
        sa.Column("jti", sa.String(64), nullable=False),
        sa.Column(
            "user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("family_id", sa.Uuid(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_refresh_tokens_jti", "refresh_tokens", ["jti"], unique=True)
    op.create_index("ix_refresh_tokens_user_id", "refresh_tokens", ["user_id"])
    op.create_index("ix_refresh_tokens_family_id", "refresh_tokens", ["family_id"])


def downgrade() -> None:
    for table in (
        "refresh_tokens",
        "role_permissions",
        "user_roles",
        "permissions",
        "roles",
        "users",
    ):
        op.drop_table(table)

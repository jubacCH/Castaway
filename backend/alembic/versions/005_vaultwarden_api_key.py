"""Add personal API key columns to vaultwarden_configs

Revision ID: 005
Revises: 004
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "005"
down_revision: Union[str, None] = "004"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("vaultwarden_configs", sa.Column("encrypted_client_id", sa.Text(), nullable=True))
    op.add_column("vaultwarden_configs", sa.Column("encrypted_client_secret", sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column("vaultwarden_configs", "encrypted_client_secret")
    op.drop_column("vaultwarden_configs", "encrypted_client_id")

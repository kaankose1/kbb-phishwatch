"""Faz 1 başlangıç şeması

Revision ID: 0001
Revises:
"""
from alembic import op

from app.core.models import Base

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")
    # Başlangıç sürümü modellerden üretilir; sonraki değişiklikler yeni bir
    # Alembic sürümü olarak (op.add_column vb.) eklenmelidir.
    Base.metadata.create_all(bind=op.get_bind())


def downgrade() -> None:
    Base.metadata.drop_all(bind=op.get_bind())

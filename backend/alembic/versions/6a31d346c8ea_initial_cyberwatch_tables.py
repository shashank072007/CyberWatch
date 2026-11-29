"""Initial CyberWatch tables

Revision ID: 6a31d346c8ea
Revises: 
Create Date: 2026-11-13 01:14:58.233870

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '6a31d346c8ea'
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    from app.database import Base
    import app.models  # noqa: F401
    Base.metadata.create_all(bind=op.get_bind())


def downgrade() -> None:
    """Downgrade schema."""
    from app.database import Base
    import app.models  # noqa: F401
    Base.metadata.drop_all(bind=op.get_bind())

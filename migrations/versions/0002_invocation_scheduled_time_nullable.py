from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = '0002'
down_revision: Union[str, Sequence[str], None] = '0001'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

def upgrade() -> None:
    op.alter_column('generator_invocations', 'scheduled_time',
               existing_type=postgresql.TIMESTAMP(timezone=True),
               nullable=True)

def downgrade() -> None:
    op.alter_column('generator_invocations', 'scheduled_time',
               existing_type=postgresql.TIMESTAMP(timezone=True),
               nullable=False)

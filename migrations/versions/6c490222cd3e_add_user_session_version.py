
"""add user session version

Revision ID: 6c490222cd3e
Revises: 996f773c6103
Create Date: 2026-12-14 09:01:08.277147

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = '6c490222cd3e'
down_revision = '996f773c6103'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        'users',
        sa.Column(
            'session_version',
            sa.Integer(),
            nullable=False,
            server_default='1'
        )
    )


def downgrade():
    op.drop_column('users', 'session_version')

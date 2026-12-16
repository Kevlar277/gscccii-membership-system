
"""add user email verification fields

Revision ID: fdbc6480bb7a
Revises: 3fb3cdb3ee5f
Create Date: 2026-12-10
"""

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'fdbc6480bb7a'
down_revision = '3fb3cdb3ee5f'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('users', schema=None) as batch_op:
        batch_op.add_column(
            sa.Column('email', sa.String(length=254), nullable=True)
        )

        batch_op.add_column(
            sa.Column(
                'is_email_verified',
                sa.Boolean(),
                nullable=False,
                server_default=sa.false()
            )
        )

        batch_op.create_unique_constraint(
            'uq_users_email',
            ['email']
        )


def downgrade():
    with op.batch_alter_table('users', schema=None) as batch_op:
        batch_op.drop_constraint(
            'uq_users_email',
            type_='unique'
        )

        batch_op.drop_column('is_email_verified')
        batch_op.drop_column('email')

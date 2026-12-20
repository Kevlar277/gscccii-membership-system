
"""add role and membership status check constraints

Revision ID: 6aaf333b947a
Revises: 7dc9c26d333f
Create Date: 2026-12-20 15:19:46.325711

"""

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = '6aaf333b947a'
down_revision = '7dc9c26d333f'
branch_labels = None
depends_on = None


def upgrade():
    # Restrict user roles to supported values.
    with op.batch_alter_table("users") as batch_op:
        batch_op.create_check_constraint(
            "ck_users_valid_role",
            "role IN ('admin', 'staff', 'viewer')"
        )

    # Restrict membership statuses to supported values.
    with op.batch_alter_table("members") as batch_op:
        batch_op.create_check_constraint(
            "ck_members_valid_membership_status",
            "membership_status IN "
            "('Active', 'On Leave', 'Withdrawn', 'Non-Renewal')"
        )


def downgrade():
    # Remove membership status constraint.
    with op.batch_alter_table("members") as batch_op:
        batch_op.drop_constraint(
            "ck_members_valid_membership_status",
            type_="check"
        )

    # Remove user role constraint.
    with op.batch_alter_table("users") as batch_op:
        batch_op.drop_constraint(
            "ck_users_valid_role",
            type_="check"
        )

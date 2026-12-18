"""Daily maintenance task for PythonAnywhere Scheduled Tasks.

Run once per day via: python cleanup.py
"""
import os
from datetime import date

from app import app, AVATAR_DIR
from models import db, Plan, User


def run_cleanup():
    today = date.today()
    with app.app_context():
        expired_plans = Plan.query.filter(
            Plan.date < today,
            Plan.status.in_(['active', 'filled']),
        ).all()
        for plan in expired_plans:
            plan.status = 'expired'

        used_avatars = {
            row[0] for row in db.session.query(User.avatar_filename).filter(
                User.avatar_filename.isnot(None)
            ).all()
        }
        removed_files = 0
        if os.path.isdir(AVATAR_DIR):
            for name in os.listdir(AVATAR_DIR):
                if name not in used_avatars:
                    path = os.path.join(AVATAR_DIR, name)
                    if os.path.isfile(path):
                        os.remove(path)
                        removed_files += 1

        db.session.commit()
        print(f'Expired plans: {len(expired_plans)}, removed orphan avatars: {removed_files}')


if __name__ == '__main__':
    run_cleanup()

from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin
from datetime import datetime, timezone

db = SQLAlchemy()


def utcnow_naive():
    """Return current UTC time as naive datetime for SQLite compatibility."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(200), nullable=False)
    birth_date = db.Column(db.Date, nullable=False)
    avatar_filename = db.Column(db.String(255), nullable=True)
    city = db.Column(db.String(100), default='')
    bio = db.Column(db.Text, default='')
    email = db.Column(db.String(120), default='')
    telegram_chat_id = db.Column(db.String(64), default='')
    notify_email = db.Column(db.Boolean, default=False)
    notify_telegram = db.Column(db.Boolean, default=False)
    is_admin = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=utcnow_naive)


class Plan(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    author_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    activity = db.Column(db.String(200), nullable=False)
    location = db.Column(db.String(200), nullable=False)
    city = db.Column(db.String(100), default='')
    date = db.Column(db.Date, nullable=False)
    time = db.Column(db.Time, nullable=False)
    description = db.Column(db.Text, default='')
    max_people = db.Column(db.Integer, default=1)
    status = db.Column(db.String(20), default='active')
    created_at = db.Column(db.DateTime, default=utcnow_naive)

    author = db.relationship('User', backref='plans')


class Response(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    plan_id = db.Column(db.Integer, db.ForeignKey('plan.id'), nullable=False)
    respondent_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    response_type = db.Column(db.String(20), nullable=False)
    alt_time_1 = db.Column(db.Time, nullable=True)
    alt_time_2 = db.Column(db.Time, nullable=True)
    chosen_alt = db.Column(db.Integer, nullable=True)
    status = db.Column(db.String(20), default='pending')
    author_last_read_msg_id = db.Column(db.Integer, default=0)
    respondent_last_read_msg_id = db.Column(db.Integer, default=0)
    author_met = db.Column(db.Boolean, default=False)
    respondent_met = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=utcnow_naive)

    plan = db.relationship('Plan', backref='responses')
    respondent = db.relationship('User', backref='responses')


class Message(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    response_id = db.Column(db.Integer, db.ForeignKey('response.id'), nullable=False)
    sender_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    content = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow_naive)

    response = db.relationship('Response', backref='messages')
    sender = db.relationship('User')


class Block(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    blocker_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    blocked_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow_naive)

    __table_args__ = (db.UniqueConstraint('blocker_id', 'blocked_id'),)


class Report(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    reporter_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    target_type = db.Column(db.String(20), nullable=False)  # 'plan', 'user', 'chat'
    target_id = db.Column(db.Integer, nullable=False)
    reason = db.Column(db.String(500), nullable=False)
    status = db.Column(db.String(20), default='open')  # 'open', 'resolved', 'dismissed'
    created_at = db.Column(db.DateTime, default=utcnow_naive)

    reporter = db.relationship('User', backref='reports_sent')

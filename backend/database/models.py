"""SQLAlchemy database models for ScamShield."""

import json
from datetime import datetime, timezone

from flask_login import UserMixin
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import check_password_hash, generate_password_hash

db = SQLAlchemy()


def utc_now() -> datetime:
    """Return the current timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class User(UserMixin, db.Model):
    """Registered user account."""

    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    reset_token_hash = db.Column(db.String(255), nullable=True)
    reset_token_expires_at = db.Column(db.DateTime(timezone=True), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), default=utc_now, nullable=False)

    scans = db.relationship(
        "ScanRecord", back_populates="user", cascade="all, delete-orphan"
    )
    feedbacks = db.relationship(
        "ScanFeedback", back_populates="user", cascade="all, delete-orphan"
    )

    def set_password(self, raw_password: str) -> None:
        """Hash and store the user's password securely."""
        self.password_hash = generate_password_hash(raw_password)

    def check_password(self, raw_password: str) -> bool:
        """Verify a plaintext password against the stored hash."""
        return check_password_hash(self.password_hash, raw_password)

    def __repr__(self) -> str:
        return f"<User id={self.id} email={self.email!r}>"


class ScanRecord(db.Model):
    """Stored message analysis result and risk breakdown."""

    __tablename__ = "scan_records"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.id"), nullable=True, index=True
    )
    message_text = db.Column(db.Text, nullable=False)
    message_type = db.Column(db.String(32), default="SMS", nullable=False)

    classification = db.Column(db.String(32), nullable=False)
    category = db.Column(db.String(64), nullable=True)
    risk_score = db.Column(db.Integer, nullable=False)
    risk_level = db.Column(db.String(16), nullable=False)
    model_confidence = db.Column(db.Float, nullable=False)

    indicators_json = db.Column(db.Text, default="[]", nullable=False)
    url_analysis_json = db.Column(db.Text, default="[]", nullable=False)
    explanation_simple = db.Column(db.Text, nullable=False)
    explanation_technical = db.Column(db.Text, nullable=False)
    recommendations_json = db.Column(db.Text, default="[]", nullable=False)

    created_at = db.Column(
        db.DateTime(timezone=True), default=utc_now, nullable=False, index=True
    )

    user = db.relationship("User", back_populates="scans")
    feedbacks = db.relationship(
        "ScanFeedback", back_populates="scan", cascade="all, delete-orphan"
    )

    def to_dict(self) -> dict:
        """Serialize the scan record and parsed JSON metadata."""
        return {
            "id": self.id,
            "user_id": self.user_id,
            "message_text": self.message_text,
            "message_type": self.message_type,
            "classification": self.classification,
            "category": self.category,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "model_confidence": self.model_confidence,
            "indicators": json.loads(self.indicators_json or "[]"),
            "url_analysis": json.loads(self.url_analysis_json or "[]"),
            "explanation_simple": self.explanation_simple,
            "explanation_technical": self.explanation_technical,
            "recommendations": json.loads(self.recommendations_json or "[]"),
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class ScanFeedback(db.Model):
    """User correction or feedback on a scan prediction."""

    __tablename__ = "scan_feedback"

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(
        db.Integer, db.ForeignKey("scan_records.id"), nullable=False, index=True
    )
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.id"), nullable=True, index=True
    )
    reported_label = db.Column(db.String(32), nullable=False)
    comment = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), default=utc_now, nullable=False)

    scan = db.relationship("ScanRecord", back_populates="feedbacks")
    user = db.relationship("User", back_populates="feedbacks")

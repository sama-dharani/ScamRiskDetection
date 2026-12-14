"""Tests for ScamShield database models and app initialization."""

import unittest

from backend.app import create_app
from backend.database.models import ScanFeedback, ScanRecord, User, db


class DatabaseModelTests(unittest.TestCase):
    """Verify User, ScanRecord, and ScanFeedback models."""

    def setUp(self) -> None:
        self.app = create_app(
            {
                "TESTING": True,
                "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
                "WTF_CSRF_ENABLED": False,
            }
        )
        self.ctx = self.app.app_context()
        self.ctx.push()

    def tearDown(self) -> None:
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def test_user_password_hashing_and_scan_relations(self) -> None:
        user = User(full_name="Test User", email="test@example.com")
        user.set_password("StrongPass123!")
        db.session.add(user)
        db.session.commit()

        self.assertNotEqual(user.password_hash, "StrongPass123!")
        self.assertTrue(user.check_password("StrongPass123!"))
        self.assertFalse(user.check_password("WrongPass"))

        scan = ScanRecord(
            user_id=user.id,
            message_text="URGENT! Verify your KYC now.",
            message_type="SMS",
            classification="Scam",
            category="Banking phishing",
            risk_score=92,
            risk_level="Critical",
            model_confidence=0.95,
            explanation_simple="Uses urgency and requests KYC verification.",
            explanation_technical="TF-IDF + rule indicators matched urgency/KYC.",
        )
        db.session.add(scan)
        db.session.commit()

        feedback = ScanFeedback(
            scan_id=scan.id,
            user_id=user.id,
            reported_label="Scam",
            comment="Confirmed phishing SMS.",
        )
        db.session.add(feedback)
        db.session.commit()

        self.assertEqual(len(user.scans), 1)
        self.assertEqual(scan.to_dict()["risk_score"], 92)
        self.assertEqual(len(scan.feedbacks), 1)

    def test_health_endpoint(self) -> None:
        client = self.app.test_client()
        resp = client.get("/health")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json(), {"status": "ok", "service": "ScamShield"})


if __name__ == "__main__":
    unittest.main()

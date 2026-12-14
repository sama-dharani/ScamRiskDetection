"""End-to-end tests for ScamShield scanner, results, PDF, dashboard, and privacy."""

import unittest

from backend.app import create_app
from backend.database.models import ScanRecord, db
from backend.routes.auth import _failed_attempts


class AppEndToEndTests(unittest.TestCase):
    """Verify full user & guest workflows across ScamShield."""

    def setUp(self) -> None:
        _failed_attempts.clear()
        self.app = create_app(
            {
                "TESTING": True,
                "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
                "WTF_CSRF_ENABLED": False,
            }
        )
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

    def tearDown(self) -> None:
        db.session.remove()
        db.drop_all()
        self.ctx.pop()
        _failed_attempts.clear()

    def _register_and_login(
        self, email: str, name: str = "User One", password: str = "StrongPass123!"
    ) -> None:
        self.client.post(
            "/register",
            data={
                "full_name": name,
                "email": email,
                "password": password,
                "confirm_password": password,
                "agree_terms": "y",
            },
        )
        self.client.post("/login", data={"email": email, "password": password})

    def test_guest_scan_and_pdf_download(self) -> None:
        resp = self.client.post(
            "/scanner",
            data={
                "message_type": "SMS",
                "message_text": (
                    "URGENT! Your bank account will be blocked today. "
                    "Verify your KYC immediately at http://bank-verify-example.com"
                ),
            },
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Potential Scam Detected", resp.data)
        self.assertIn(b"View Technical Details", resp.data)
        self.assertIn(b"http://bank-verify-example.com", resp.data)

        pdf = self.client.get("/results/guest/download-pdf")
        self.assertEqual(pdf.status_code, 200)
        self.assertEqual(pdf.mimetype, "application/pdf")
        self.assertTrue(pdf.data.startswith(b"%PDF-1.4"))
        self.assertEqual(ScanRecord.query.count(), 0)

    def test_authenticated_scan_dashboard_history_insights_feedback_settings(self) -> None:
        self._register_and_login("user1@example.com", name="User One")

        # Empty state dashboard
        empty_dash = self.client.get("/dashboard")
        self.assertEqual(empty_dash.status_code, 200)
        self.assertIn(b"You haven't scanned any messages yet.", empty_dash.data)

        # Submit one scam and one legitimate message
        r_scam = self.client.post(
            "/scanner",
            data={
                "message_type": "SMS",
                "message_text": (
                    "URGENT! Your bank account will be blocked today. "
                    "Verify your KYC immediately at http://bank-verify-example.com"
                ),
            },
            follow_redirects=True,
        )
        self.assertEqual(r_scam.status_code, 200)
        self.assertIn(b"Banking phishing", r_scam.data)

        r_legit = self.client.post(
            "/scanner",
            data={
                "message_type": "WhatsApp",
                "message_text": "Hey, are we still meeting at the coffee shop at 5 PM?",
            },
            follow_redirects=True,
        )
        self.assertEqual(r_legit.status_code, 200)
        self.assertIn(b"Likely Legitimate Message", r_legit.data)

        # Dashboard reflects real DB stats (2 total, 1 scam, 1 legit, 50.0% scam rate)
        dash = self.client.get("/dashboard")
        self.assertEqual(dash.status_code, 200)
        self.assertIn(b"50.0%", dash.data)

        scans = ScanRecord.query.order_by(ScanRecord.id.asc()).all()
        self.assertEqual(len(scans), 2)
        scam_id = scans[0].id

        # Download PDF for owned scan
        pdf = self.client.get(f"/results/{scam_id}/download-pdf")
        self.assertEqual(pdf.status_code, 200)
        self.assertTrue(pdf.data.startswith(b"%PDF-1.4"))

        # Submit feedback on owned scan
        fb = self.client.post(
            f"/results/{scam_id}/feedback",
            data={"reported_label": "Scam", "comment": "Accurate flag."},
            follow_redirects=True,
        )
        self.assertEqual(fb.status_code, 200)
        self.assertIn(b"Thank you! Your feedback has been recorded.", fb.data)

        # History filtering & Insights & Feedback pages load cleanly
        hist = self.client.get("/history?classification=Scam&q=KYC")
        self.assertEqual(hist.status_code, 200)
        self.assertIn(b"Banking phishing", hist.data)

        insights = self.client.get("/insights")
        self.assertEqual(insights.status_code, 200)
        self.assertIn(b"Threat Insights", insights.data)

        fb_page = self.client.get("/feedback")
        self.assertEqual(fb_page.status_code, 200)
        self.assertIn(b"Accurate flag.", fb_page.data)

        # Settings: update profile & clear history
        prof = self.client.post(
            "/settings",
            data={"action": "update_profile", "profile-full_name": "Updated Name"},
            follow_redirects=True,
        )
        self.assertEqual(prof.status_code, 200)
        self.assertIn(b"Profile updated successfully.", prof.data)

        cleared = self.client.post("/settings/clear-history", follow_redirects=True)
        self.assertEqual(cleared.status_code, 200)
        self.assertEqual(ScanRecord.query.count(), 0)

    def test_cross_user_privacy_isolation(self) -> None:
        self._register_and_login("owner@example.com", name="Owner")
        self.client.post(
            "/scanner",
            data={
                "message_type": "SMS",
                "message_text": "URGENT! Verify your KYC at http://bank-verify-example.com",
            },
        )
        owner_scan_id = ScanRecord.query.first().id
        self.client.post("/logout")

        self._register_and_login("other@example.com", name="Other User")
        self.assertEqual(self.client.get(f"/results/{owner_scan_id}").status_code, 404)
        self.assertEqual(
            self.client.get(f"/results/{owner_scan_id}/download-pdf").status_code, 404
        )
        self.assertEqual(
            self.client.post(
                f"/results/{owner_scan_id}/feedback",
                data={"reported_label": "Legitimate"},
            ).status_code,
            404,
        )
        self.assertEqual(
            self.client.post(f"/history/{owner_scan_id}/delete").status_code, 404
        )
        hist = self.client.get("/history")
        self.assertNotIn(b"bank-verify-example.com", hist.data)

    def test_api_scan_endpoint(self) -> None:
        bad = self.client.post("/api/scan", json={"message": "hi"})
        self.assertEqual(bad.status_code, 400)

        ok = self.client.post(
            "/api/scan",
            json={
                "message": "Congratulations! You won $5,000. Claim prize at http://tinyurl.com/win",
                "message_type": "Email",
            },
        )
        self.assertEqual(ok.status_code, 200)
        data = ok.get_json()
        self.assertEqual(data["classification"], "Scam")
        self.assertIn("risk_score", data)
        self.assertIn("model_confidence", data)
        self.assertIn("url_analysis", data)


if __name__ == "__main__":
    unittest.main()

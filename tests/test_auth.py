"""Tests for ScamShield landing page and authentication flows."""

import unittest

from backend.app import create_app
from backend.database.models import User, db
from backend.routes.auth import _failed_attempts


class AuthFlowTests(unittest.TestCase):
    """Verify registration, login, rate limiting, reset, and logout."""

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

    def _register_user(
        self, email: str = "alice@example.com", password: str = "StrongPass123!"
    ):
        return self.client.post(
            "/register",
            data={
                "full_name": "Alice Shield",
                "email": email,
                "password": password,
                "confirm_password": password,
                "agree_terms": "y",
            },
            follow_redirects=False,
        )

    def test_landing_page_and_protected_dashboard_redirect(self) -> None:
        home_resp = self.client.get("/")
        self.assertEqual(home_resp.status_code, 200)
        self.assertIn(b"Think Before You Click", home_resp.data)

        dash_resp = self.client.get("/dashboard", follow_redirects=False)
        self.assertEqual(dash_resp.status_code, 302)
        self.assertIn("/login", dash_resp.headers["Location"])

    def test_registration_and_duplicate_email_check(self) -> None:
        resp = self._register_user()
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login", resp.headers["Location"])

        dup = self._register_user()
        self.assertEqual(dup.status_code, 400)
        self.assertIn(b"already exists", dup.data)

    def test_login_logout_and_generic_error(self) -> None:
        self._register_user()

        # Unknown email and wrong password produce identical generic error.
        bad_email = self.client.post(
            "/login",
            data={"email": "nobody@example.com", "password": "WrongPassword1"},
        )
        bad_pass = self.client.post(
            "/login",
            data={"email": "alice@example.com", "password": "WrongPassword1"},
        )
        self.assertEqual(bad_email.status_code, 401)
        self.assertEqual(bad_pass.status_code, 401)
        self.assertIn(b"Invalid email or password.", bad_email.data)
        self.assertIn(b"Invalid email or password.", bad_pass.data)

        # Open redirect attempt is ignored and falls back to /dashboard.
        ok = self.client.post(
            "/login?next=https://evil.example.com/phish",
            data={"email": "alice@example.com", "password": "StrongPass123!"},
            follow_redirects=False,
        )
        self.assertEqual(ok.status_code, 302)
        self.assertTrue(ok.headers["Location"].endswith("/dashboard"))

        dash = self.client.get("/dashboard")
        self.assertEqual(dash.status_code, 200)
        self.assertIn(b"Alice Shield", dash.data)

        out = self.client.post("/logout", follow_redirects=False)
        self.assertEqual(out.status_code, 302)
        self.assertEqual(
            self.client.get("/dashboard", follow_redirects=False).status_code, 302
        )

    def test_login_rate_limiting(self) -> None:
        self._register_user()
        for _ in range(5):
            r = self.client.post(
                "/login",
                data={"email": "alice@example.com", "password": "WrongPassword1"},
            )
            self.assertEqual(r.status_code, 401)

        blocked = self.client.post(
            "/login",
            data={"email": "alice@example.com", "password": "StrongPass123!"},
        )
        self.assertEqual(blocked.status_code, 429)
        self.assertIn(b"Too many failed login attempts", blocked.data)

    def test_forgot_and_reset_password_flow(self) -> None:
        self._register_user()
        req = self.client.post(
            "/forgot-password",
            data={"email": "alice@example.com"},
            follow_redirects=True,
        )
        self.assertEqual(req.status_code, 200)
        token = self.app.config.get("LAST_RESET_TOKEN")
        self.assertIsNotNone(token)

        reset = self.client.post(
            f"/reset-password/{token}",
            data={
                "password": "NewStrongPassword99!",
                "confirm_password": "NewStrongPassword99!",
            },
            follow_redirects=False,
        )
        self.assertEqual(reset.status_code, 302)

        user = User.query.filter_by(email="alice@example.com").first()
        self.assertTrue(user.check_password("NewStrongPassword99!"))
        self.assertIsNone(user.reset_token_hash)


if __name__ == "__main__":
    unittest.main()

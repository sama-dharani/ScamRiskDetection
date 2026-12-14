"""Authentication routes, forms, and rate limiting for ScamShield."""

import hashlib
import secrets
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from flask import (
    Blueprint,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    url_for,
)
from flask_login import current_user, login_required, login_user, logout_user
from flask_wtf import FlaskForm
from wtforms import BooleanField, PasswordField, StringField
from wtforms.validators import DataRequired, Email, EqualTo, Length

from backend.database.models import User, db, utc_now

auth_bp = Blueprint("auth", __name__)

MAX_LOGIN_ATTEMPTS = 5
LOGIN_WINDOW_SECONDS = 60
RESET_TOKEN_MINUTES = 30

# Tracks failed login timestamps per (ip, email) key.
_failed_attempts: dict[tuple[str, str], list[float]] = defaultdict(list)


def _hash_token(raw_token: str) -> str:
    """Return SHA-256 hex digest of a password reset token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _prune_attempts(key: tuple[str, str], now: float) -> list[float]:
    """Keep only failed login timestamps inside the active rate-limit window."""
    cutoff = now - LOGIN_WINDOW_SECONDS
    recent = [ts for ts in _failed_attempts[key] if ts > cutoff]
    if recent:
        _failed_attempts[key] = recent
    else:
        _failed_attempts.pop(key, None)
    return recent


def _is_rate_limited(ip_addr: str, email: str) -> bool:
    """Return True if the caller exceeded the login attempt threshold."""
    key = (ip_addr, email)
    recent = _prune_attempts(key, time.monotonic())
    return len(recent) >= MAX_LOGIN_ATTEMPTS


def _record_failed_attempt(ip_addr: str, email: str) -> None:
    """Record a failed login timestamp for rate limiting."""
    now = time.monotonic()
    key = (ip_addr, email)
    _prune_attempts(key, now)
    _failed_attempts[key].append(now)


def _clear_failed_attempts(ip_addr: str, email: str) -> None:
    """Reset failure tracking after a successful authentication."""
    _failed_attempts.pop((ip_addr, email), None)


def _is_safe_next_url(target: str | None) -> bool:
    """Ensure post-login redirect stays within this application."""
    if not target:
        return False
    parts = urlsplit(target)
    return not parts.scheme and not parts.netloc and target.startswith("/")


class RegisterForm(FlaskForm):
    """Registration form for new ScamShield users."""

    full_name = StringField(
        "Full name",
        validators=[
            DataRequired(message="Full name is required."),
            Length(min=2, max=120, message="Name must be between 2 and 120 characters."),
        ],
    )
    email = StringField(
        "Email address",
        validators=[
            DataRequired(message="Email address is required."),
            Email(message="Enter a valid email address."),
            Length(max=255),
        ],
    )
    password = PasswordField(
        "Password",
        validators=[
            DataRequired(message="Password is required."),
            Length(min=8, max=128, message="Password must be at least 8 characters."),
        ],
    )
    confirm_password = PasswordField(
        "Confirm password",
        validators=[
            DataRequired(message="Please confirm your password."),
            EqualTo("password", message="Passwords must match."),
        ],
    )
    agree_terms = BooleanField(
        "I agree to the Terms and Privacy Policy",
        validators=[DataRequired(message="You must accept the terms to register.")],
    )


class LoginForm(FlaskForm):
    """Login form for existing ScamShield users."""

    email = StringField(
        "Email address",
        validators=[
            DataRequired(message="Email address is required."),
            Email(message="Enter a valid email address."),
        ],
    )
    password = PasswordField(
        "Password",
        validators=[DataRequired(message="Password is required.")],
    )
    remember = BooleanField("Remember me")


class ForgotPasswordForm(FlaskForm):
    """Request a password reset link by email."""

    email = StringField(
        "Email address",
        validators=[
            DataRequired(message="Email address is required."),
            Email(message="Enter a valid email address."),
        ],
    )


class ResetPasswordForm(FlaskForm):
    """Set a new password using a valid reset token."""

    password = PasswordField(
        "New password",
        validators=[
            DataRequired(message="New password is required."),
            Length(min=8, max=128, message="Password must be at least 8 characters."),
        ],
    )
    confirm_password = PasswordField(
        "Confirm new password",
        validators=[
            DataRequired(message="Please confirm your new password."),
            EqualTo("password", message="Passwords must match."),
        ],
    )


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    """Create a new user account and redirect to login."""
    if current_user.is_authenticated:
        return redirect(url_for("main.dashboard"))

    form = RegisterForm()
    if form.validate_on_submit():
        normalized_email = form.email.data.strip().lower()
        existing = User.query.filter_by(email=normalized_email).first()
        if existing:
            form.email.errors.append("An account with this email already exists.")
            return render_template("register.html", form=form), 400

        user = User(
            full_name=form.full_name.data.strip(),
            email=normalized_email,
        )
        user.set_password(form.password.data)
        db.session.add(user)
        db.session.commit()

        flash("Account created successfully. Please sign in.", "success")
        return redirect(url_for("auth.login"))

    status = 400 if request.method == "POST" else 200
    return render_template("register.html", form=form), status


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    """Authenticate an existing user with rate limiting and generic errors."""
    if current_user.is_authenticated:
        return redirect(url_for("main.dashboard"))

    form = LoginForm()
    if form.validate_on_submit():
        normalized_email = form.email.data.strip().lower()
        ip_addr = request.remote_addr or "unknown"

        if _is_rate_limited(ip_addr, normalized_email):
            flash(
                "Too many failed login attempts. Please wait a minute and try again.",
                "danger",
            )
            return render_template("login.html", form=form), 429

        user = User.query.filter_by(email=normalized_email).first()
        if user is None or not user.check_password(form.password.data):
            _record_failed_attempt(ip_addr, normalized_email)
            flash("Invalid email or password.", "danger")
            return render_template("login.html", form=form), 401

        _clear_failed_attempts(ip_addr, normalized_email)
        login_user(user, remember=form.remember.data)

        next_page = request.args.get("next")
        if _is_safe_next_url(next_page):
            return redirect(next_page)
        return redirect(url_for("main.dashboard"))

    status = 400 if request.method == "POST" else 200
    return render_template("login.html", form=form), status


@auth_bp.post("/logout")
@login_required
def logout():
    """Invalidate the current authenticated session."""
    logout_user()
    flash("You have been logged out.", "info")
    return redirect(url_for("main.home"))


@auth_bp.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    """Generate a time-limited password reset token without leaking email existence."""
    form = ForgotPasswordForm()
    if form.validate_on_submit():
        normalized_email = form.email.data.strip().lower()
        user = User.query.filter_by(email=normalized_email).first()

        if user:
            raw_token = secrets.token_urlsafe(32)
            user.reset_token_hash = _hash_token(raw_token)
            user.reset_token_expires_at = utc_now() + timedelta(
                minutes=RESET_TOKEN_MINUTES
            )
            db.session.commit()

            reset_url = url_for("auth.reset_password", token=raw_token, _external=True)
            current_app.logger.info(
                "Password reset link generated for %s: %s", normalized_email, reset_url
            )
            if current_app.config.get("TESTING"):
                current_app.config["LAST_RESET_TOKEN"] = raw_token

        flash(
            "If an account exists for that email, a password reset link has been sent.",
            "info",
        )
        return redirect(url_for("auth.login"))

    return render_template("forgot_password.html", form=form)


@auth_bp.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token: str):
    """Verify a password reset token and update the user's password."""
    token_hash = _hash_token(token)
    user = User.query.filter_by(reset_token_hash=token_hash).first()

    now = utc_now()
    expires_at = user.reset_token_expires_at if user else None
    if expires_at is not None and expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)

    if user is None or expires_at is None or expires_at < now:
        flash("This password reset link is invalid or has expired.", "danger")
        return redirect(url_for("auth.forgot_password"))

    form = ResetPasswordForm()
    if form.validate_on_submit():
        user.set_password(form.password.data)
        user.reset_token_hash = None
        user.reset_token_expires_at = None
        db.session.commit()

        flash("Your password has been updated. Please sign in.", "success")
        return redirect(url_for("auth.login"))

    return render_template("reset_password.html", form=form, token=token)

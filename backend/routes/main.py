"""Primary workspace, dashboard, history, insights, feedback, and settings routes."""

import json
from collections import Counter
from pathlib import Path

from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from flask_wtf import FlaskForm
from wtforms import PasswordField, SelectField, StringField, TextAreaField
from wtforms.validators import DataRequired, EqualTo, Length

from backend.database.models import ScanFeedback, ScanRecord, db

main_bp = Blueprint("main", __name__)

METRICS_PATH = (
    Path(__file__).resolve().parent.parent.parent
    / "ml"
    / "saved_models"
    / "metrics.json"
)


class ProfileSettingsForm(FlaskForm):
    """Form to update the logged-in user's profile name."""

    full_name = StringField(
        "Full name",
        validators=[
            DataRequired(message="Full name is required."),
            Length(min=2, max=120),
        ],
    )


class PasswordChangeForm(FlaskForm):
    """Form to change the logged-in user's password."""

    current_password = PasswordField(
        "Current password",
        validators=[DataRequired(message="Current password is required.")],
    )
    new_password = PasswordField(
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
            EqualTo("new_password", message="Passwords must match."),
        ],
    )


class WorkspaceFeedbackForm(FlaskForm):
    """Submit prediction feedback from the Feedback page."""

    scan_id = SelectField("Select scan", coerce=int, validators=[DataRequired()])
    reported_label = SelectField(
        "Correct label",
        choices=[("Scam", "Scam"), ("Legitimate", "Legitimate")],
        validators=[DataRequired()],
    )
    comment = TextAreaField("Notes (optional)", validators=[Length(max=1000)])


@main_bp.get("/")
def home():
    """Render the ScamShield landing page."""
    return render_template("index.html")


@main_bp.get("/dashboard")
@login_required
def dashboard():
    """Render the authenticated user's overview dashboard with real DB stats."""
    user_scans = (
        ScanRecord.query.filter_by(user_id=current_user.id)
        .order_by(ScanRecord.created_at.desc())
        .all()
    )

    total_scans = len(user_scans)
    scam_count = sum(1 for s in user_scans if s.classification == "Scam")
    legit_count = sum(1 for s in user_scans if s.classification == "Legitimate")
    uncertain_count = sum(1 for s in user_scans if s.classification == "Uncertain")
    scam_rate = round((scam_count / total_scans) * 100, 1) if total_scans > 0 else 0.0

    stats = {
        "total_scans": total_scans,
        "scam_count": scam_count,
        "legit_count": legit_count,
        "uncertain_count": uncertain_count,
        "scam_rate": scam_rate,
    }

    recent_scans = [s.to_dict() for s in user_scans[:5]]
    return render_template(
        "dashboard.html",
        user=current_user,
        stats=stats,
        recent_scans=recent_scans,
    )


@main_bp.get("/history")
@login_required
def history():
    """List and filter the logged-in user's private scan history."""
    classification_filter = (request.args.get("classification") or "All").strip()
    search_query = (request.args.get("q") or "").strip()

    query = ScanRecord.query.filter_by(user_id=current_user.id)
    if classification_filter in {"Scam", "Legitimate", "Uncertain"}:
        query = query.filter_by(classification=classification_filter)
    if search_query:
        query = query.filter(ScanRecord.message_text.ilike(f"%{search_query}%"))

    records = [s.to_dict() for s in query.order_by(ScanRecord.created_at.desc()).all()]
    return render_template(
        "history.html",
        scans=records,
        classification_filter=classification_filter,
        search_query=search_query,
    )


@main_bp.post("/history/<int:scan_id>/delete")
@login_required
def delete_scan(scan_id: int):
    """Delete a single scan record owned by the current user."""
    record = ScanRecord.query.filter_by(
        id=scan_id, user_id=current_user.id
    ).first()
    if record is None:
        abort(404)

    db.session.delete(record)
    db.session.commit()
    flash("Scan record deleted.", "info")
    return redirect(url_for("main.history"))


@main_bp.get("/insights")
@login_required
def insights():
    """Show scam category trends and risk breakdowns for the logged-in user."""
    user_scans = ScanRecord.query.filter_by(user_id=current_user.id).all()
    total = len(user_scans)

    category_counts = Counter(
        (s.category or "Uncategorized") for s in user_scans
    ).most_common()
    risk_counts = Counter(s.risk_level for s in user_scans)
    channel_counts = Counter(s.message_type for s in user_scans)

    model_metrics = None
    if METRICS_PATH.exists():
        model_metrics = json.loads(METRICS_PATH.read_text(encoding="utf-8"))

    return render_template(
        "insights.html",
        total_scans=total,
        category_counts=category_counts,
        risk_counts=risk_counts,
        channel_counts=channel_counts,
        model_metrics=model_metrics,
    )


@main_bp.route("/feedback", methods=["GET", "POST"])
@login_required
def feedback():
    """View submitted prediction feedback and report corrections."""
    user_scans = (
        ScanRecord.query.filter_by(user_id=current_user.id)
        .order_by(ScanRecord.created_at.desc())
        .limit(25)
        .all()
    )

    form = WorkspaceFeedbackForm()
    form.scan_id.choices = [
        (s.id, f"#{s.id} · {s.classification} ({s.risk_score}/100) — {s.message_text[:45]}...")
        for s in user_scans
    ]

    if request.method == "POST":
        if not user_scans:
            flash("Scan a message first before submitting feedback.", "info")
            return redirect(url_for("main.feedback"))

        if form.validate_on_submit():
            target = ScanRecord.query.filter_by(
                id=form.scan_id.data, user_id=current_user.id
            ).first()
            if target is None:
                abort(404)

            fb = ScanFeedback(
                scan_id=target.id,
                user_id=current_user.id,
                reported_label=form.reported_label.data,
                comment=(form.comment.data or "").strip() or None,
            )
            db.session.add(fb)
            db.session.commit()
            flash("Feedback submitted. Thank you for helping improve ScamShield!", "success")
            return redirect(url_for("main.feedback"))

    submitted = (
        ScanFeedback.query.filter_by(user_id=current_user.id)
        .order_by(ScanFeedback.created_at.desc())
        .all()
    )
    return render_template(
        "feedback.html",
        form=form,
        has_scans=bool(user_scans),
        submitted_feedback=submitted,
    )


@main_bp.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    """Manage profile name, password updates, and personal scan privacy."""
    profile_form = ProfileSettingsForm(prefix="profile", full_name=current_user.full_name)
    password_form = PasswordChangeForm(prefix="password")

    action = request.form.get("action")
    if request.method == "POST":
        if action == "update_profile" and profile_form.validate_on_submit():
            current_user.full_name = profile_form.full_name.data.strip()
            db.session.commit()
            flash("Profile updated successfully.", "success")
            return redirect(url_for("main.settings"))

        if action == "change_password" and password_form.validate_on_submit():
            if not current_user.check_password(password_form.current_password.data):
                password_form.current_password.errors.append("Current password is incorrect.")
            else:
                current_user.set_password(password_form.new_password.data)
                db.session.commit()
                flash("Password changed successfully.", "success")
                return redirect(url_for("main.settings"))

    scan_count = ScanRecord.query.filter_by(user_id=current_user.id).count()
    return render_template(
        "settings.html",
        profile_form=profile_form,
        password_form=password_form,
        scan_count=scan_count,
    )


@main_bp.post("/settings/clear-history")
@login_required
def clear_history():
    """Delete all scan records belonging to the current user."""
    records = ScanRecord.query.filter_by(user_id=current_user.id).all()
    for record in records:
        db.session.delete(record)
    db.session.commit()
    flash("Your personal scan history has been cleared.", "info")
    return redirect(url_for("main.settings"))

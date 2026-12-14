"""Scanner, scan results, PDF export, feedback, and JSON scan API routes."""

import json

from flask import (
    Blueprint,
    Response,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_login import current_user, login_required
from flask_wtf import FlaskForm
from wtforms import SelectField, TextAreaField
from wtforms.validators import DataRequired, Length

from backend.database.models import ScanFeedback, ScanRecord, db
from backend.services.pdf_report import build_scan_pdf
from backend.services.risk_engine import assess_message

scanner_bp = Blueprint("scanner", __name__)

ALLOWED_MESSAGE_TYPES = [("SMS", "SMS"), ("Email", "Email"), ("WhatsApp", "WhatsApp")]


class ScanForm(FlaskForm):
    """Message submission form for the ScamShield scanner."""

    message_type = SelectField(
        "Message channel",
        choices=ALLOWED_MESSAGE_TYPES,
        default="SMS",
    )
    message_text = TextAreaField(
        "Suspicious message",
        validators=[
            DataRequired(message="Please paste a message to analyse."),
            Length(
                min=5,
                max=5000,
                message="Message must be between 5 and 5000 characters.",
            ),
        ],
    )


class FeedbackForm(FlaskForm):
    """Form allowing users to report an inaccurate scan classification."""

    reported_label = SelectField(
        "Actual classification",
        choices=[("Scam", "Scam"), ("Legitimate", "Legitimate")],
        validators=[DataRequired()],
    )
    comment = TextAreaField(
        "Additional details (optional)",
        validators=[Length(max=1000)],
    )


def _save_scan_for_user(user_id: int, assessment: dict) -> ScanRecord:
    """Persist an assessment result to the logged-in user's private scan history."""
    record = ScanRecord(
        user_id=user_id,
        message_text=assessment["message_text"],
        message_type=assessment["message_type"],
        classification=assessment["classification"],
        category=assessment["category"],
        risk_score=assessment["risk_score"],
        risk_level=assessment["risk_level"],
        model_confidence=assessment["model_confidence"],
        indicators_json=json.dumps(assessment["indicators"]),
        url_analysis_json=json.dumps(assessment["url_analysis"]),
        explanation_simple=assessment["explanation_simple"],
        explanation_technical=assessment["explanation_technical"],
        recommendations_json=json.dumps(assessment["recommendations"]),
    )
    db.session.add(record)
    db.session.commit()
    return record


@scanner_bp.route("/scanner", methods=["GET", "POST"])
def scan_message():
    """Render the message scanner or analyse a submitted message."""
    form = ScanForm()

    if form.validate_on_submit():
        msg_type = form.message_type.data or "SMS"
        assessment = assess_message(form.message_text.data, message_type=msg_type)

        if current_user.is_authenticated:
            record = _save_scan_for_user(current_user.id, assessment)
            return redirect(url_for("scanner.view_result", scan_id=record.id))

        # Guest users get full results & PDF export without persisting personal history.
        session["guest_last_scan"] = assessment
        return redirect(url_for("scanner.view_guest_result"))

    status = 400 if request.method == "POST" else 200
    return render_template("scanner.html", form=form), status


@scanner_bp.post("/api/scan")
def api_scan():
    """REST JSON endpoint for real-time message analysis."""
    payload = request.get_json(silent=True) or {}
    message_text = (payload.get("message") or "").strip()
    message_type = (payload.get("message_type") or "SMS").strip()
    if message_type not in {"SMS", "Email", "WhatsApp"}:
        message_type = "SMS"

    if len(message_text) < 5 or len(message_text) > 5000:
        return (
            jsonify(
                {
                    "error": "Message must be between 5 and 5000 characters.",
                }
            ),
            400,
        )

    assessment = assess_message(message_text, message_type=message_type)
    if current_user.is_authenticated:
        record = _save_scan_for_user(current_user.id, assessment)
        assessment["scan_id"] = record.id
        assessment["saved_to_history"] = True
    else:
        session["guest_last_scan"] = assessment
        assessment["scan_id"] = None
        assessment["saved_to_history"] = False

    return jsonify(assessment), 200


@scanner_bp.get("/results/<int:scan_id>")
@login_required
def view_result(scan_id: int):
    """Display detailed scan results for a record owned by the current user."""
    record = ScanRecord.query.filter_by(
        id=scan_id, user_id=current_user.id
    ).first()
    if record is None:
        abort(404)

    feedback_form = FeedbackForm()
    return render_template(
        "results.html",
        scan=record.to_dict(),
        is_guest=False,
        feedback_form=feedback_form,
        existing_feedback=record.feedbacks,
    )


@scanner_bp.get("/results/guest")
def view_guest_result():
    """Display the most recent guest scan stored in the user's session."""
    guest_scan = session.get("guest_last_scan")
    if not guest_scan:
        flash("Run a scan first to view results.", "info")
        return redirect(url_for("scanner.scan_message"))

    return render_template(
        "results.html",
        scan=guest_scan,
        is_guest=True,
        feedback_form=None,
        existing_feedback=[],
    )


@scanner_bp.post("/results/<int:scan_id>/feedback")
@login_required
def submit_result_feedback(scan_id: int):
    """Record user feedback correcting or confirming a scan prediction."""
    record = ScanRecord.query.filter_by(
        id=scan_id, user_id=current_user.id
    ).first()
    if record is None:
        abort(404)

    form = FeedbackForm()
    if form.validate_on_submit():
        fb = ScanFeedback(
            scan_id=record.id,
            user_id=current_user.id,
            reported_label=form.reported_label.data,
            comment=(form.comment.data or "").strip() or None,
        )
        db.session.add(fb)
        db.session.commit()
        flash("Thank you! Your feedback has been recorded.", "success")
    else:
        flash("Please choose a valid classification for your feedback.", "danger")

    return redirect(url_for("scanner.view_result", scan_id=record.id))


@scanner_bp.get("/results/<int:scan_id>/download-pdf")
@login_required
def download_result_pdf(scan_id: int):
    """Download a PDF analysis report for a scan owned by the current user."""
    record = ScanRecord.query.filter_by(
        id=scan_id, user_id=current_user.id
    ).first()
    if record is None:
        abort(404)

    pdf_bytes = build_scan_pdf(record.to_dict())
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="scamshield-report-{record.id}.pdf"'
        },
    )


@scanner_bp.get("/results/guest/download-pdf")
def download_guest_pdf():
    """Download a PDF analysis report for the current guest scan."""
    guest_scan = session.get("guest_last_scan")
    if not guest_scan:
        flash("No scan report found to download.", "info")
        return redirect(url_for("scanner.scan_message"))

    pdf_bytes = build_scan_pdf(guest_scan)
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={
            "Content-Disposition": 'attachment; filename="scamshield-guest-report.pdf"'
        },
    )

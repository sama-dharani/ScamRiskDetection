"""Unified risk scoring, classification, explanation, and safety recommendations."""

from backend.services.ml_engine import predict_message
from backend.services.rule_engine import analyze_indicators
from backend.services.url_analyzer import analyze_urls


def map_risk_level(risk_score: int) -> str:
    """Map numeric risk score (0-100) to severity band."""
    if risk_score <= 29:
        return "Low"
    if risk_score <= 59:
        return "Medium"
    if risk_score <= 79:
        return "High"
    return "Critical"


def _build_recommendations(
    classification: str, category: str, has_urls: bool
) -> list[str]:
    """Generate actionable next-step guidance tailored to the scan outcome."""
    if classification == "Legitimate":
        return [
            "No strong phishing indicators were detected, but remain cautious with unexpected requests.",
            "Verify financial or account notifications through the sender's official app or website.",
            "Never share passwords, PINs, or one-time passcodes with anyone.",
        ]

    actions = []
    if has_urls:
        actions.append("Do not click the suspicious link or enter any personal details on it.")
    actions.append("Never share your OTP, PIN, password, or bank card details.")

    if "Banking" in category:
        actions.append("Open your bank's official mobile app independently to check your account status.")
    elif "Delivery" in category:
        actions.append("Track your parcel directly on the official courier website using your order ID.")
    else:
        actions.append("Contact the organization independently using an official phone number or website.")

    actions.append("Block the sender and report the suspicious message as spam/phishing.")
    return actions


def _build_explanations(
    classification: str,
    category: str,
    risk_score: int,
    risk_level: str,
    ml_result: dict,
    rule_result: dict,
    url_result: dict,
) -> tuple[str, str]:
    """Build both plain-language and technical explanations for the scan."""
    indicators = rule_result["indicators"]
    urls = url_result["urls"]
    matched_categories = rule_result["matched_categories"]

    if classification == "Scam":
        reasons = []
        if matched_categories:
            reasons.append(
                f"it triggers {', '.join(c.lower() for c in matched_categories)} signals"
            )
        if urls:
            insecure = any(not u["https"] for u in urls)
            if insecure:
                reasons.append("it includes an unencrypted external link")
            else:
                reasons.append("it directs you to an external link")

        reason_text = (
            " and ".join(reasons)
            if reasons
            else "its wording closely matches known scam patterns"
        )
        simple = (
            f"ScamShield flagged this message as a potential {category.lower()} attempt "
            f"because {reason_text}. Do not trust urgent demands or unfamiliar links based "
            f"only on the sender's display name."
        )
    elif classification == "Uncertain":
        simple = (
            "This message contains mixed or moderate warning signals, so ScamShield cannot "
            "confidently confirm whether it is safe. Avoid treating uncertainty as proof "
            "that the message is legitimate—verify the request through an official channel first."
        )
    else:
        simple = (
            "This message shows no significant suspicious indicators or high-risk links. "
            "Still verify unexpected payment, account, or personal requests independently."
        )

    url_summary = "No URLs detected."
    if urls:
        flags = []
        if any(not u["https"] for u in urls):
            flags.append("non-HTTPS link")
        if any(u["ip_hostname"] for u in urls):
            flags.append("IP-based host")
        if any(u["shortener"] for u in urls):
            flags.append("URL shortener")
        if any(u["impersonation_indicators"] == "Needs investigation" for u in urls):
            flags.append("suspicious domain pattern")
        url_summary = (
            f"{len(urls)} external URL(s) inspected"
            + (f" ({', '.join(flags)})" if flags else " (no static red flags)")
            + "."
        )

    technical = (
        f"Classifier: {ml_result['model_name']} | "
        f"Predicted class: {ml_result['predicted_label']} "
        f"(model confidence: {ml_result['model_confidence'] * 100:.1f}%, "
        f"scam probability: {ml_result['scam_probability'] * 100:.1f}%). "
        f"Combined risk score: {risk_score}/100 ({risk_level}). "
        f"Rule indicators matched: {len(indicators)} "
        f"({', '.join(matched_categories) if matched_categories else 'none'}). "
        f"URL check: {url_summary}"
    )

    return simple, technical


def assess_message(message_text: str, message_type: str = "SMS") -> dict:
    """Run full ML + rule + URL risk assessment on a suspicious message."""
    cleaned_text = message_text.strip()
    ml_result = predict_message(cleaned_text)
    rule_result = analyze_indicators(cleaned_text)
    url_result = analyze_urls(cleaned_text)

    # Combine ML probability (0-55), rule indicators (0-30), and URL risk (0-25).
    ml_points = ml_result["scam_probability"] * 55.0
    rule_points = (rule_result["rule_score"] / 100.0) * 30.0
    url_points = (url_result["url_risk_score"] / 100.0) * 25.0
    raw_score = round(ml_points + rule_points + url_points)

    # Boost clearly high-signal messages so strong phishing isn't diluted if no URL is present.
    if ml_result["scam_probability"] >= 0.85 and len(rule_result["indicators"]) >= 2:
        raw_score = max(raw_score, 75)

    risk_score = max(0, min(100, raw_score))
    risk_level = map_risk_level(risk_score)

    scam_prob = ml_result["scam_probability"]
    if risk_score >= 60 or (scam_prob >= 0.72 and risk_score >= 45):
        classification = "Scam"
    elif risk_score >= 30 or scam_prob >= 0.40:
        classification = "Uncertain"
    else:
        classification = "Legitimate"

    category = (
        "General legitimate"
        if classification == "Legitimate"
        else ml_result["suggested_category"]
    )

    explanation_simple, explanation_technical = _build_explanations(
        classification=classification,
        category=category,
        risk_score=risk_score,
        risk_level=risk_level,
        ml_result=ml_result,
        rule_result=rule_result,
        url_result=url_result,
    )
    recommendations = _build_recommendations(
        classification=classification,
        category=category,
        has_urls=bool(url_result["urls"]),
    )

    return {
        "message_text": cleaned_text,
        "message_type": message_type,
        "classification": classification,
        "category": category,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "model_confidence": ml_result["model_confidence"],
        "scam_probability": ml_result["scam_probability"],
        "model_name": ml_result["model_name"],
        "indicators": rule_result["indicators"],
        "url_analysis": url_result["urls"],
        "explanation_simple": explanation_simple,
        "explanation_technical": explanation_technical,
        "recommendations": recommendations,
    }

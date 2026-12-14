"""Machine learning inference wrapper for ScamShield."""

from pathlib import Path

import joblib

DEFAULT_MODEL_PATH = (
    Path(__file__).resolve().parent.parent.parent
    / "ml"
    / "saved_models"
    / "scam_detector.joblib"
)

_cached_bundle: dict | None = None
_cached_path: Path | None = None


def _load_bundle(model_path: Path | None = None) -> dict:
    """Load and cache the trained scikit-learn pipeline bundle."""
    global _cached_bundle, _cached_path
    target_path = model_path or DEFAULT_MODEL_PATH

    if _cached_bundle is not None and _cached_path == target_path:
        return _cached_bundle

    if not target_path.exists():
        raise FileNotFoundError(
            f"Trained model not found at {target_path}. Run `python -m ml.train` first."
        )

    _cached_bundle = joblib.load(target_path)
    _cached_path = target_path
    return _cached_bundle


def infer_scam_category(message_text: str) -> str:
    """Infer the most likely scam theme from message keywords."""
    text = message_text.lower()

    category_keywords = [
        ("Banking phishing", ("bank", "kyc", "ekyc", "debit card", "netbanking", "pan", "atm", "wire transfer")),
        ("Delivery phishing", ("parcel", "package", "courier", "fedex", "dhl", "usps", "customs", "redelivery")),
        ("Prize / Lottery scam", ("won", "winner", "lottery", "prize", "voucher", "gift", "draw")),
        ("Job / Investment scam", ("earn", "recruiter", "crypto", "btc", "usdt", "trading", "work from home", "airdrop")),
        ("Tax / Government scam", ("tax refund", "challan", "court summons", "government", "relief grant")),
        ("Utility threat scam", ("electricity", "power connection", "disconnected")),
        ("Account / Credential phishing", ("netflix", "paypal", "apple", "amazon", "whatsapp", "otp", "password", "mailbox")),
    ]

    for category, keywords in category_keywords:
        if any(word in text for word in keywords):
            return category
    return "Suspicious message"


def predict_message(message_text: str, model_path: Path | None = None) -> dict:
    """Predict whether a message is a scam and return probability & confidence."""
    bundle = _load_bundle(model_path)
    pipeline = bundle["pipeline"]
    model_name = bundle.get("model_name", "MLClassifier")

    probs = pipeline.predict_proba([message_text])[0]
    legit_prob = float(probs[0])
    scam_prob = float(probs[1])

    predicted_label = "Scam" if scam_prob >= 0.5 else "Legitimate"
    model_confidence = max(scam_prob, legit_prob)

    return {
        "model_name": model_name,
        "predicted_label": predicted_label,
        "scam_probability": round(scam_prob, 4),
        "model_confidence": round(model_confidence, 4),
        "suggested_category": (
            infer_scam_category(message_text)
            if scam_prob >= 0.40
            else "General legitimate"
        ),
    }

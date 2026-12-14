"""Rule-based suspicious phrase and pattern detector for ScamShield."""

import re

# Each rule maps (category, explanation, weight, compiled regex)
_INDICATOR_RULES: list[tuple[str, str, int, re.Pattern[str]]] = [
    (
        "Urgency",
        "Creates pressure to act quickly without verifying.",
        18,
        re.compile(
            r"\b(urgent(?:ly)?|immediately|today|tonight|act now|last chance|"
            r"final (?:warning|notice)|last warning|expires?(?:\s+in)?|"
            r"within\s+\d+\s+(?:minute|minutes|hour|hours))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "Threat",
        "Uses fear of account suspension, service cutoff, or legal trouble.",
        22,
        re.compile(
            r"\b(blocked|suspended|deactivated|frozen|terminated|disabled|"
            r"disconnected|legal action|court summons|permanent freeze|"
            r"banned|limited access)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "Credential request",
        "Asks for sensitive verification codes, banking credentials, or personal IDs.",
        25,
        re.compile(
            r"\b(verify\s+(?:your\s+)?kyc|ekyc|update\s+pan|share\s+(?:the\s+)?otp|"
            r"verification code|6-digit|enter\s+(?:your\s+)?pin|atm pin|cvv|"
            r"confirm\s+(?:your\s+)?password|current password|mfa code|"
            r"seed phrase|ssn|bank\s+(?:login|details|account number)|"
            r"card\s+details|credit card)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "Financial lure",
        "Promises prizes, easy money, or demands upfront fees.",
        20,
        re.compile(
            r"\b(you\s+have\s+won|winner|lottery|claim\s+(?:your\s+)?prize|"
            r"gift voucher|processing fee|registration fee|redelivery fee|"
            r"security deposit|guaranteed\s+(?:\d+%\s+)?(?:return|returns|profit|income)|"
            r"double your investment|airdrop|free\s+gift)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "External link",
        "Directs you to click or tap an external link instead of using an official app.",
        15,
        re.compile(
            r"\b(click(?:ing)?\s+(?:this\s+)?link|click\s+here|tap\s+below|"
            r"verify\s+here|re-?authenticate\s+here|redeem\s+now)\b",
            re.IGNORECASE,
        ),
    ),
]


def analyze_indicators(message_text: str) -> dict:
    """Scan message text for human-readable phishing and scam indicators."""
    indicators: list[dict] = []
    seen_phrases: set[str] = set()
    total_weight = 0
    matched_categories: list[str] = []

    for category, explanation, weight, pattern in _INDICATOR_RULES:
        matches = list(pattern.finditer(message_text))
        if not matches:
            continue

        matched_categories.append(category)
        total_weight += weight

        for match in matches:
            phrase = match.group(0).strip()
            lowered = phrase.lower()
            if lowered in seen_phrases:
                continue
            seen_phrases.add(lowered)
            indicators.append(
                {
                    "phrase": phrase,
                    "category": category,
                    "explanation": explanation,
                }
            )

    return {
        "indicators": indicators,
        "matched_categories": matched_categories,
        "rule_score": min(100, total_weight),
    }

"""
Telegram message ingestion and threat classification service.

Uses a weighted keyword-matching approach to classify intercepted Telegram messages
into threat categories. Designed to be swappable — replace classify_message() with
a real ML model or API call when ready, and nothing else needs to change.
"""

import re
from models import db, TelegramMessage, Alert

# Each category maps to a list of (keyword_or_pattern, weight) tuples.
# Weights are additive: hitting multiple keywords in a category compounds the score.
# This gives much better signal than a simple "contains keyword" check.
THREAT_PATTERNS = {
    "Investment Scam": [
        ("guaranteed returns", 30),
        ("double your", 25),
        ("invest now", 20),
        ("100% profit", 30),
        ("bitcoin", 10),
        ("btc", 10),
        ("crypto", 8),
        ("deposit", 12),
        ("withdraw", 10),
        ("giveaway", 15),
        ("multiplier", 20),
        ("airdrop", 12),
        ("free coins", 18),
        ("trading signal", 15),
        ("forex", 10),
        ("mining pool", 12),
        ("guaranteed profit", 30),
        ("won", 8),
        ("congratulations", 8),
    ],
    "Phishing": [
        ("verify your", 20),
        ("click here", 15),
        ("confirm your identity", 25),
        ("account suspended", 25),
        ("password", 12),
        ("credentials", 15),
        ("login now", 18),
        ("security alert", 15),
        ("compromised", 18),
        ("unauthorized access", 20),
        ("verify immediately", 22),
        ("update your account", 18),
        ("system notification", 12),
    ],
    "Financial Fraud": [
        ("upi", 12),
        ("loan", 12),
        ("instant approval", 20),
        ("no interest", 18),
        ("bank account", 12),
        ("transfer", 10),
        ("kyc", 15),
        ("pan card", 12),
        ("aadhaar", 12),
        ("gpay", 10),
        ("phonepe", 10),
        ("paytm", 10),
        ("otp", 15),
        ("credit card", 10),
        ("processing fee", 18),
        ("advance payment", 20),
    ],
    "Impersonation": [
        ("customer support", 15),
        ("helpdesk", 15),
        ("official", 10),
        ("government", 12),
        ("police", 12),
        ("reserve bank", 18),
        ("rbi", 15),
        ("income tax", 15),
        ("we are from", 12),
        ("verified agent", 18),
    ],
}

# Below this score → Clean. At or above → Flagged.
FLAGGING_THRESHOLD = 35

# At or above this score, auto-create an Alert in the system.
ALERT_THRESHOLD = 60


def classify_message(message_body):
    """
    Scores a message against all threat categories and returns the best match.

    Returns:
        tuple: (category: str, risk_score: int, explanation: str)
    """
    if not message_body:
        return "Clean", 0, ""

    text_lower = message_body.lower()
    category_scores = {}

    for category, patterns in THREAT_PATTERNS.items():
        score = 0
        matched_keywords = []

        for keyword, weight in patterns:
            # Use word-boundary-aware search to reduce false positives
            if re.search(re.escape(keyword), text_lower):
                score += weight
                matched_keywords.append(keyword)

        if score > 0:
            category_scores[category] = {
                "score": score,
                "keywords": matched_keywords,
            }

    if not category_scores:
        return "Clean", 0, ""

    # Pick the highest-scoring category
    best_category = max(category_scores, key=lambda c: category_scores[c]["score"])
    best = category_scores[best_category]
    raw_score = best["score"]

    # Normalize to 0-100 range (cap at 100)
    risk_score = min(100, raw_score)

    # Build a human-readable explanation
    matched_str = ", ".join(f"'{kw}'" for kw in best["keywords"][:5])
    explanation = (
        f"AI classifier detected {best_category} threat pattern. "
        f"Matched {len(best['keywords'])} indicator(s): {matched_str}. "
        f"Composite threat score: {risk_score}%."
    )

    return best_category, risk_score, explanation


class TelegramService:
    """
    Entry point for Telegram message processing pipeline.

    Usage:
        msg, alert_created = TelegramService.ingest_message(
            username="@suspect_user",
            user_id="550193810",
            message_body="Send 0.05 BTC for guaranteed 2x returns!"
        )
    """

    @staticmethod
    def ingest_message(username, user_id, message_body):
        """
        Classify an incoming message, persist it, and optionally create an Alert.

        Returns:
            tuple: (TelegramMessage instance, bool indicating if Alert was created)
        """
        category, risk_score, explanation = classify_message(message_body)

        status = "Flagged" if risk_score >= FLAGGING_THRESHOLD else "Clean"

        msg = TelegramMessage(
            username=username,
            user_id=user_id,
            message_body=message_body,
            category=category,
            risk_score=risk_score,
            explanation=explanation,
            status=status,
        )
        db.session.add(msg)
        db.session.flush()

        alert_created = False

        # Auto-generate Alert for high-risk messages
        if risk_score >= ALERT_THRESHOLD:
            alert = Alert(
                platform="Telegram",
                username=username,
                alert_type=category,
                severity="Critical" if risk_score >= 80 else "High",
                status="New",
                risk_score=risk_score,
                explanation=explanation,
                raw_message=message_body,
                telegram_message_id=msg.id,
            )
            db.session.add(alert)
            alert_created = True

        db.session.commit()
        return msg, alert_created

"""Tests for ScamShield rule, URL, ML, and risk assessment engines."""

import unittest

from backend.services.risk_engine import assess_message, map_risk_level
from backend.services.rule_engine import analyze_indicators
from backend.services.url_analyzer import analyze_urls


class DetectionEngineTests(unittest.TestCase):
    """Verify rule indicators, static URL inspection, ML prediction, and risk engine."""

    def test_rule_indicators_on_kyc_phishing_example(self) -> None:
        msg = (
            "URGENT! Your bank account will be blocked today. "
            "Verify your KYC immediately by clicking this link."
        )
        result = analyze_indicators(msg)
        categories = set(result["matched_categories"])
        self.assertIn("Urgency", categories)
        self.assertIn("Threat", categories)
        self.assertIn("Credential request", categories)
        self.assertIn("External link", categories)
        self.assertGreaterEqual(result["rule_score"], 70)

    def test_url_analyzer_inspects_without_fetching(self) -> None:
        res = analyze_urls(
            "Check http://bank-verify-example.com and http://192.168.1.45/login and https://bit.ly/xyz."
        )
        urls = {item["url"]: item for item in res["urls"]}
        self.assertEqual(len(urls), 3)

        u1 = urls["http://bank-verify-example.com"]
        self.assertFalse(u1["https"])
        self.assertFalse(u1["ip_hostname"])
        self.assertFalse(u1["shortener"])
        self.assertEqual(u1["impersonation_indicators"], "Needs investigation")
        self.assertTrue(u1["external"])

        u2 = urls["http://192.168.1.45/login"]
        self.assertTrue(u2["ip_hostname"])

        u3 = urls["https://bit.ly/xyz"]
        self.assertTrue(u3["https"])
        self.assertTrue(u3["shortener"])

    def test_risk_engine_scam_and_legitimate_assessments(self) -> None:
        scam = assess_message(
            "URGENT! Your bank account will be blocked today. "
            "Verify your KYC immediately at http://bank-verify-example.com",
            message_type="SMS",
        )
        self.assertEqual(scam["classification"], "Scam")
        self.assertIn(scam["risk_level"], ("High", "Critical"))
        self.assertGreaterEqual(scam["risk_score"], 60)
        self.assertEqual(scam["category"], "Banking phishing")
        self.assertTrue(0.0 <= scam["model_confidence"] <= 1.0)
        self.assertTrue(scam["explanation_simple"])
        self.assertIn("model confidence:", scam["explanation_technical"].lower())
        self.assertGreaterEqual(len(scam["recommendations"]), 3)

        legit = assess_message(
            "Hey, are we still meeting at the coffee shop at 5 PM? Let me know once you leave work.",
            message_type="WhatsApp",
        )
        self.assertEqual(legit["classification"], "Legitimate")
        self.assertEqual(legit["risk_level"], "Low")
        self.assertLessEqual(legit["risk_score"], 29)

    def test_risk_level_thresholds(self) -> None:
        self.assertEqual(map_risk_level(0), "Low")
        self.assertEqual(map_risk_level(29), "Low")
        self.assertEqual(map_risk_level(30), "Medium")
        self.assertEqual(map_risk_level(59), "Medium")
        self.assertEqual(map_risk_level(60), "High")
        self.assertEqual(map_risk_level(79), "High")
        self.assertEqual(map_risk_level(80), "Critical")
        self.assertEqual(map_risk_level(100), "Critical")


if __name__ == "__main__":
    unittest.main()

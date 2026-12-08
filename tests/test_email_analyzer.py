import unittest

from email_analyzer import analyze_email, extract_urls


class TestEmailAnalyzer(unittest.TestCase):
    def test_empty_email_rejected(self):
        with self.assertRaises(ValueError):
            analyze_email("  ")

    def test_non_string_rejected(self):
        with self.assertRaises(TypeError):
            analyze_email(None)

    def test_safe_looking_message_has_no_findings(self):
        result = analyze_email(
            "Hello, our meeting is scheduled for Friday. Please review the attached agenda."
        )
        self.assertEqual(result["risk_level"], "Low")
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["findings"], [])

    def test_urgent_language_is_flagged(self):
        result = analyze_email("Urgent: act now or your account will be blocked.")
        self.assertTrue(any(f["category"] == "Urgency" for f in result["findings"]))
        self.assertGreater(result["risk_score"], 0)

    def test_password_and_otp_request_are_flagged(self):
        result = analyze_email("Reply with your password and OTP verification code.")
        categories = {f["category"] for f in result["findings"]}
        self.assertIn("Sensitive information", categories)
        self.assertEqual(result["risk_level"], "Critical")

    def test_shortened_url_is_flagged(self):
        result = analyze_email("Verify here: https://bit.ly/example")
        self.assertTrue(
            any("shortening service" in f["detail"] for f in result["findings"])
        )
        self.assertEqual(result["urls_found"], ["https://bit.ly/example"])

    def test_ip_address_url_is_flagged(self):
        result = analyze_email("Sign in: http://192.0.2.10/login")
        self.assertTrue(any("IP address" in f["detail"] for f in result["findings"]))

    def test_regular_url_is_extracted_and_marked_unverified(self):
        message = "Visit https://example.com/help."
        self.assertEqual(extract_urls(message), ["https://example.com/help"])
        result = analyze_email(message)
        self.assertEqual(result["risk_level"], "Medium")
        self.assertTrue(any(f["category"] == "Unverified link" for f in result["findings"]))

    def test_score_is_capped(self):
        text = (
            "Urgent act now. Your account will be blocked. "
            "Send password, OTP, CVV, PIN and bank details. "
            "https://bit.ly/a http://192.0.2.10"
        )
        result = analyze_email(text)
        self.assertEqual(result["risk_score"], 10)
        self.assertEqual(result["risk_level"], "Critical")


if __name__ == "__main__":
    unittest.main()

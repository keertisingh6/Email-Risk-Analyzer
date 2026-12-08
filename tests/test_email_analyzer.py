import unittest
from pathlib import Path

from email_analyzer import (
    analyze_csv,
    analyze_email,
    extract_urls,
    is_brand_lookalike,
    is_raw_ip,
)


class TestEmailAnalyzer(unittest.TestCase):
    def test_urgency_is_flagged(self):
        result = analyze_email("Account suspended", "Act immediately to restore access.")
        self.assertTrue(any("Urgent" in item["reason"] for item in result["reasons"]))

    def test_password_otp_and_bank_details_are_flagged(self):
        result = analyze_email(
            "Verification", "Send your password, OTP and bank details."
        )
        reasons = " ".join(item["reason"] for item in result["reasons"])
        self.assertIn("Password request", reasons)
        self.assertIn("OTP request", reasons)
        self.assertIn("Bank or payment information request", reasons)
        self.assertEqual(result["risk_label"], "High")

    def test_shortened_link_is_flagged(self):
        result = analyze_email("Verify", "Continue at https://bit.ly/check")
        self.assertTrue(any("Shortened link" in item["reason"] for item in result["reasons"]))

    def test_raw_ip_link_is_flagged(self):
        self.assertTrue(is_raw_ip("192.0.2.1"))
        result = analyze_email("Invoice", "Open http://192.0.2.1/file")
        self.assertTrue(any("raw IP" in item["reason"] for item in result["reasons"]))

    def test_brand_lookalike_is_flagged(self):
        self.assertEqual(is_brand_lookalike("paypa1.com"), "paypal")
        result = analyze_email("Payment", "Visit https://paypa1.com/login")
        self.assertTrue(any("lookalike" in item["reason"] for item in result["reasons"]))

    def test_attachment_is_flagged(self):
        result = analyze_email("Document", "Please see the file.", "invoice.zip")
        self.assertTrue(any("Attachment present" in item["reason"] for item in result["reasons"]))

    def test_links_are_extracted_with_regex(self):
        self.assertEqual(
            extract_urls("Visit https://example.com/page and www.example.org."),
            ["https://example.com/page", "www.example.org"],
        )

    def test_empty_email_rejected(self):
        with self.assertRaises(ValueError):
            analyze_email("", "")

    def test_sample_dataset_has_ten_emails_and_five_each(self):
        path = Path(__file__).resolve().parents[1] / "samples" / "sample_emails.csv"
        results = analyze_csv(path)
        self.assertEqual(len(results), 10)
        self.assertEqual(sum(row["expected_label"] == "Low" for row in results), 5)
        self.assertEqual(sum(row["expected_label"] == "High" for row in results), 5)

    def test_every_high_result_has_at_least_two_reasons(self):
        path = Path(__file__).resolve().parents[1] / "samples" / "sample_emails.csv"
        results = analyze_csv(path)
        for row in results:
            if row["risk_label"] == "High":
                self.assertGreaterEqual(len(row["reasons"]), 2)

    def test_safe_emails_are_not_all_flagged(self):
        path = Path(__file__).resolve().parents[1] / "samples" / "sample_emails.csv"
        results = analyze_csv(path)
        safe = [row for row in results if row["expected_label"] == "Low"]
        self.assertTrue(any(row["risk_label"] == "Low" for row in safe))


if __name__ == "__main__":
    unittest.main()

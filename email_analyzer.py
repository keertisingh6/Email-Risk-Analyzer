"""Rule-based email risk analyzer.

This tool flags suspicious indicators for review. It is not a spam filter,
does not verify sender identity, and cannot guarantee that an email is safe.
"""
from __future__ import annotations

import argparse
import re
from dataclasses import asdict, dataclass
from urllib.parse import urlparse


URGENCY_PATTERNS = {
    "urgent language": re.compile(
        r"\b(urgent|immediately|act now|action required|final warning|"
        r"account (?:will be|is) (?:blocked|suspended)|expires? today)\b",
        re.IGNORECASE,
    ),
    "threatening or pressure language": re.compile(
        r"\b(avoid (?:closure|suspension)|within \d+ hours?|"
        r"limited time|failure to respond)\b",
        re.IGNORECASE,
    ),
}
SENSITIVE_PATTERNS = {
    "password request": re.compile(r"\b(password|passcode|login credentials)\b", re.I),
    "OTP or verification-code request": re.compile(
        r"\b(OTP|one[- ]time password|verification code|security code)\b", re.I
    ),
    "financial information request": re.compile(
        r"\b(bank details|credit card|debit card|CVV|PIN|account number)\b", re.I
    ),
}
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy", "rebrand.ly",
    "shorturl.at", "ow.ly", "buff.ly",
}
URL_PATTERN = re.compile(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+", re.I)
EMAIL_PATTERN = re.compile(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}")


@dataclass(frozen=True)
class Finding:
    category: str
    detail: str
    points: int


def _clean_url(raw_url: str) -> str:
    return raw_url.rstrip(".,;:!?)]}")


def extract_urls(text: str) -> list[str]:
    """Extract HTTP(S) and www-style URLs from text."""
    return [_clean_url(match.group(0)) for match in URL_PATTERN.finditer(text)]


def _hostname(url: str) -> str | None:
    candidate = url if "://" in url else f"http://{url}"
    try:
        host = urlparse(candidate).hostname
    except ValueError:
        return None
    return host.lower().rstrip(".") if host else None


def analyze_email(email_text: str) -> dict:
    """Analyze text and return a score, risk level, and explainable findings."""
    if not isinstance(email_text, str):
        raise TypeError("Email content must be a string.")
    if not email_text.strip():
        raise ValueError("Email content cannot be empty.")

    findings: list[Finding] = []

    for label, pattern in URGENCY_PATTERNS.items():
        if pattern.search(email_text):
            findings.append(Finding("Urgency", label, 2))

    for label, pattern in SENSITIVE_PATTERNS.items():
        if pattern.search(email_text):
            findings.append(Finding("Sensitive information", label, 4))

    urls = extract_urls(email_text)
    for url in urls:
        host = _hostname(url)
        if not host:
            findings.append(
                Finding("Unverified link", f"Link destination could not be verified: {url}", 1)
            )
            findings.append(Finding("Suspicious link", f"Could not parse URL: {url}", 3))
            continue
        findings.append(
            Finding("Unverified link", f"Verify this link before opening: {host}", 1)
        )
        if host in SHORTENERS:
            findings.append(
                Finding("Suspicious link", f"URL uses a link-shortening service: {host}", 3)
            )
        if host.startswith("xn--") or ".xn--" in host:
            findings.append(
                Finding("Suspicious link", f"URL contains an internationalized domain: {host}", 3)
            )
        if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", host):
            findings.append(
                Finding("Suspicious link", f"URL uses an IP address instead of a domain: {host}", 3)
            )
        if "@" in urlparse(url if "://" in url else f"http://{url}").netloc:
            findings.append(
                Finding("Suspicious link", "URL contains an @ symbol in its authority section", 3)
            )

    score = min(sum(item.points for item in findings), 10)
    if score == 0:
        level = "Low"
    elif score <= 3:
        level = "Medium"
    elif score <= 6:
        level = "High"
    else:
        level = "Critical"

    return {
        "risk_score": score,
        "risk_level": level,
        "findings": [asdict(item) for item in findings],
        "urls_found": urls,
        "disclaimer": (
            "Heuristic result only. A low score does not prove an email is safe; "
            "verify the sender through a trusted channel and do not share secrets."
        ),
    }


def format_report(report: dict) -> str:
    """Format an analysis result for terminal display."""
    lines = [
        "=" * 54,
        "EMAIL RISK ANALYSIS",
        "=" * 54,
        f"Risk level : {report['risk_level']}",
        f"Risk score : {report['risk_score']}/10",
        "",
        "Findings:",
    ]
    if report["findings"]:
        lines.extend(
            f"- [{item['category']}] {item['detail']} (+{item['points']})"
            for item in report["findings"]
        )
    else:
        lines.append("- No configured risk indicators detected.")
    lines.extend(["", f"URLs found: {len(report['urls_found'])}"])
    lines.extend(f"- {url}" for url in report["urls_found"])
    lines.extend(["", f"Note: {report['disclaimer']}", "=" * 54])
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Check pasted email text for common phishing indicators."
    )
    parser.add_argument(
        "email_file",
        nargs="?",
        help="Optional UTF-8 text file containing the email. Reads pasted input when omitted.",
    )
    args = parser.parse_args()

    if args.email_file:
        try:
            with open(args.email_file, "r", encoding="utf-8") as file:
                content = file.read()
        except OSError as exc:
            parser.error(f"Could not read email file: {exc}")
    else:
        print("Paste the email content. Press Ctrl+Z then Enter (Windows) or Ctrl+D (macOS/Linux) when done:")
        import sys
        content = sys.stdin.read()

    try:
        result = analyze_email(content)
    except (TypeError, ValueError) as exc:
        parser.error(str(exc))
    print(format_report(result))


if __name__ == "__main__":
    main()

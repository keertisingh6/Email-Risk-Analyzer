"""Rule-based phishing indicator checker for sample email messages."""
from __future__ import annotations

import argparse
import csv
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import urlparse


URGENCY_PATTERN = re.compile(
    r"\b(urgent|immediately|act now|action required|final warning|"
    r"account (?:will be|is) (?:blocked|suspended)|expires? today)\b",
    re.IGNORECASE,
)
SENSITIVE_PATTERNS = {
    "Password request": re.compile(r"\b(password|passcode|login credentials)\b", re.I),
    "OTP request": re.compile(r"\b(OTP|one[- ]time password|verification code|security code)\b", re.I),
    "Bank or payment information request": re.compile(
        r"\b(bank details|bank account|credit card|debit card|CVV|PIN|account number)\b", re.I
    ),
}
URL_PATTERN = re.compile(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+", re.I)
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy",
    "rebrand.ly", "shorturl.at", "ow.ly", "buff.ly",
}
# This intentionally small list demonstrates basic lookalike detection; it is not exhaustive.
PROTECTED_BRANDS = {"paypal", "google", "microsoft", "apple", "amazon"}
CONFUSABLES = str.maketrans({"1": "l", "0": "o"})


@dataclass(frozen=True)
class Finding:
    reason: str
    points: int


def extract_urls(text: str) -> list[str]:
    """Extract HTTP(S) and www links using a regular expression."""
    return [
        match.group(0).rstrip(".,;:!?)]}")
        for match in URL_PATTERN.finditer(text)
    ]


def get_hostname(url: str) -> str | None:
    candidate = url if "://" in url else f"http://{url}"
    try:
        return urlparse(candidate).hostname.lower().rstrip(".") if urlparse(candidate).hostname else None
    except ValueError:
        return None


def is_raw_ip(host: str) -> bool:
    return bool(re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host))


def is_brand_lookalike(host: str) -> str | None:
    """Detect simple digit-substitution lookalikes such as paypa1.com."""
    labels = host.split(".")
    for label in labels:
        normalized = label.translate(CONFUSABLES)
        if normalized in PROTECTED_BRANDS and normalized != label:
            return normalized
    return None


def analyze_email(subject: str, body: str, attachment: str = "") -> dict:
    if not all(isinstance(value, str) for value in (subject, body, attachment)):
        raise TypeError("Subject, body, and attachment must be strings.")
    if not (subject.strip() or body.strip()):
        raise ValueError("Email subject and body cannot both be empty.")

    text = f"{subject}\n{body}"
    findings: list[Finding] = []

    if URGENCY_PATTERN.search(text):
        findings.append(Finding("Urgent or pressure language detected", 2))

    for reason, pattern in SENSITIVE_PATTERNS.items():
        if pattern.search(text):
            findings.append(Finding(reason, 4))

    attachment_name = attachment.strip()
    if attachment_name and attachment_name.lower() not in {"none", "no", "n/a"}:
        findings.append(Finding(f"Attachment present ({attachment_name}); verify before opening", 2))

    urls = extract_urls(text)
    for url in urls:
        host = get_hostname(url)
        if not host:
            findings.append(Finding(f"Could not parse link destination: {url}", 3))
            continue
        findings.append(Finding(f"Link requires sender/destination verification: {host}", 1))
        if host in SHORTENERS:
            findings.append(Finding(f"Shortened link detected: {host}", 3))
        if is_raw_ip(host):
            findings.append(Finding(f"Link uses a raw IP address: {host}", 3))
        lookalike = is_brand_lookalike(host)
        if lookalike:
            findings.append(
                Finding(f"Possible {lookalike} brand lookalike domain: {host}", 4)
            )

    score = min(sum(item.points for item in findings), 10)
    if score <= 1:
        label = "Low"
    elif score <= 4:
        label = "Medium"
    else:
        label = "High"

    return {
        "risk_score": score,
        "risk_label": label,
        "reasons": [asdict(item) for item in findings],
        "links": urls,
    }


def analyze_csv(csv_path: str | Path) -> list[dict]:
    """Analyze all sample messages in a CSV file."""
    results = []
    with open(csv_path, "r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)
        required = {"id", "expected_label", "subject", "body", "attachment"}
        if not required.issubset(reader.fieldnames or set()):
            raise ValueError(f"CSV must contain columns: {', '.join(sorted(required))}")
        for row in reader:
            report = analyze_email(row["subject"], row["body"], row["attachment"])
            results.append({
                "id": row["id"],
                "expected_label": row["expected_label"],
                **report,
            })
    return results


def print_results(results: list[dict]) -> None:
    print("\nEMAIL RISK ANALYSIS RESULTS")
    print("-" * 76)
    for item in results:
        print(
            f"{item['id']} | Expected: {item['expected_label']:<6} "
            f"| Predicted: {item['risk_label']:<6} | Score: {item['risk_score']}/10"
        )
        if item["reasons"]:
            for reason in item["reasons"]:
                print(f"    - {reason['reason']} (+{reason['points']})")
        else:
            print("    - No configured warning signs detected.")
    print("-" * 76)
    correct = sum(item["expected_label"] == item["risk_label"] for item in results)
    print(f"Correct labels: {correct}/{len(results)}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Analyze the 10 fictional sample emails in the CSV dataset."
    )
    parser.add_argument(
        "--csv",
        default=str(Path(__file__).parent / "samples" / "sample_emails.csv"),
        help="Path to the sample email CSV file.",
    )
    args = parser.parse_args()
    try:
        results = analyze_csv(args.csv)
    except (OSError, ValueError, KeyError) as exc:
        parser.error(str(exc))
    print_results(results)


if __name__ == "__main__":
    main()

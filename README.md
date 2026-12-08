# Email Risk Analyzer

A Python command-line tool that checks email text for common phishing indicators and produces an explainable risk report.

## Features

- Detects urgency and pressure language.
- Flags requests for passwords, OTPs, verification codes, and financial details.
- Extracts URLs, marks every destination as unverified, and adds stronger warnings for selected indicators such as known URL shorteners, IP-address hosts, and internationalized domain prefixes.
- Calculates a capped risk score from 0 to 10 and reports a risk level.
- Explains which rules triggered the result.
- Includes automated unit tests and GitHub Actions CI.

## Requirements

- Python 3.10 or newer
- No third-party Python packages required

## Run

Clone the repository:

```bash
git clone https://github.com/keertisingh6/Email-Risk-Analyzer.git
cd Email-Risk-Analyzer
```

Analyze a text file:

```bash
python email_analyzer.py sample_email.txt
```

Or paste email text into the terminal and finish input with Ctrl+Z then Enter on Windows, or Ctrl+D on macOS/Linux:

```bash
python email_analyzer.py
```

## Example input

```text
URGENT: Your account will be blocked today.
Reply with your password and OTP to avoid suspension.
Verify here: https://bit.ly/example
```

## Risk scoring

The score adds points for configured indicators and is capped at 10.

| Indicator | Points |
|---|---:|
| Urgency or pressure wording | 2 per matching rule |
| Sensitive information request | 4 per matching rule |
| Any detected URL (unverified by this tool) | 1 per link |\n| Selected suspicious URL indicator | 3 per URL indicator |

| Score | Risk level |
|---:|---|
| 0 | Low |
| 1–3 | Medium |
| 4–6 | High |
| 7–10 | Critical |

The score is a simple heuristic, not a probability.

## Run tests

```bash
python -m unittest discover -s tests -v
```

## Limitations and safe use

- This is a rule-based educational project, not an AI or machine-learning model.
- It analyzes pasted text or a local text file. It does not connect to an inbox or open links.
- It does not authenticate the sender, inspect attachments, check domain reputation, or know which links are trusted for a particular sender. Every URL is therefore treated as unverified, not automatically malicious.
- Legitimate emails can trigger rules, and new phishing messages may evade them.
- A Low result does not mean an email is safe. Never share passwords, OTPs, PINs, or payment details by email. Verify requests through a known, trusted contact method.

## Project structure

```text
Email-Risk-Analyzer/
├── email_analyzer.py
├── tests/
│   └── test_email_analyzer.py
├── .github/
│   └── workflows/
│       └── tests.yml
├── .gitignore
└── README.md
```

## License

This project is provided for educational use.

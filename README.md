# Email Risk Analyzer

A Python rule-based program that checks fictional email samples for common phishing warning signs, assigns a Low, Medium, or High risk label, and explains the reasons.

## Features

- Detects urgency and pressure words such as "immediately" and "account suspended".
- Flags requests for passwords, OTPs, verification codes, and bank/payment details.
- Detects attachments and asks the reader to verify them before opening.
- Extracts HTTP(S) and www links using a regular expression.
- Flags known URL shorteners, raw IP-address links, and simple brand lookalikes such as `paypa1.com`.
- Processes all 10 fictional messages from a CSV file and compares predicted labels with expected labels.
- Includes unit tests and a GitHub Actions workflow.

## Requirements

- Python 3.10 or newer
- No third-party packages required

## Run the analyzer

Clone the repository:

```bash
git clone https://github.com/keertisingh6/Email-Risk-Analyzer.git
cd Email-Risk-Analyzer
```

Run the complete sample dataset:

```bash
python email_analyzer.py
```

Use a different CSV file if needed:

```bash
python email_analyzer.py --csv samples/sample_emails.csv
```

## Detection rules and scoring

| Warning sign | Points |
|---|---:|
| Urgent or pressure language | 2 |
| Password request | 4 |
| OTP or verification-code request | 4 |
| Bank or payment information request | 4 |
| Attachment present | 2 |
| Any extracted link (unverified) | 1 |
| Known shortened link | 3 additional |
| Raw IP-address link | 3 additional |
| Possible protected-brand lookalike | 4 additional |

The total score is capped at 10.

| Score | Label |
|---:|---|
| 0–1 | Low |
| 2–4 | Medium |
| 5–10 | High |

These are simple rule-based weights, not probabilities. Multiple reasons can be reported for one email.

## Sample dataset

The file `samples/sample_emails.csv` contains 10 invented messages: five expected to be safe (Low) and five expected to be suspicious (High). No real inbox messages, names, addresses, or personal information are used.

## Results

Run `python email_analyzer.py` to reproduce the results below.

| Email ID | Expected label | Analyzer label | Explanation |
|---|---|---|---|
| S01 | Low | Low | No configured warning signs |
| S02 | Low | Low | No configured warning signs |
| S03 | Low | Low | No configured warning signs |
| S04 | Low | Low | No configured warning signs |
| S05 | Low | Medium | Attachment is present; verify before opening |
| S06 | High | High | Urgency + password request |
| S07 | High | High | Urgency + OTP request + shortened link |
| S08 | High | High | Bank details request + lookalike domain + link |
| S09 | High | High | Urgency + raw IP link + attachment |
| S10 | High | High | Urgency + login credentials + bank account request |

### False alarm

S05 is a deliberately safe workshop reminder, but it mentions an attached agenda. The analyzer labels it Medium because the program cannot inspect the file or know whether the sender is trusted. This is a false positive caused by treating every attachment as something that should be checked.

The other four safe samples receive Low labels, so the analyzer does not flag every safe email.

## Limitations

- This is a rule-based educational project, not an AI or machine-learning model.
- Brand lookalike detection uses a small list and basic digit substitutions; it will miss many impersonation techniques and may produce false positives.
- A link is not automatically malicious because it is shortened, uses an IP address, or is unfamiliar.
- The program does not open links, scan attachment contents, authenticate senders, or check live domain reputation.
- A Low label does not prove that an email is safe. Verify unusual requests through a trusted channel and never share passwords or OTPs.

## Run tests

```bash
python -m unittest discover -s tests -v
```

## Project structure

```text
Email-Risk-Analyzer/
├── email_analyzer.py
├── samples/
│   └── sample_emails.csv
├── tests/
│   └── test_email_analyzer.py
├── .github/
│   └── workflows/
│       └── tests.yml
├── .gitignore
└── README.md
```

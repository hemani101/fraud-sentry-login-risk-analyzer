# Fraud Sentry Login Risk Analyzer

A Python-based fraud detection demo that scores sign-in events and flags suspicious login behaviour using rule-based risk checks.

## Features

- Reads login events from CSV
- Scores each login using multiple risk rules
- Flags suspicious activity such as repeated failures, new device, VPN usage, unusual location, and impossible travel
- Outputs a risk report as CSV
- Uses simple, explainable logic suitable for portfolio and learning purposes

## Tech Stack

- Python 3
- CSV data processing
- Rule-based risk scoring
- Command-line interface

## How to Run

```bash
python fraud_sentry.py --input sample_logins.csv --output risk_report.csv
```

Then open `risk_report.csv` to view the risk score and decision for each login.

## Risk Rules

| Rule | Risk Points |
| --- | --- |
| Failed login | +20 |
| New device | +25 |
| VPN/proxy detected | +25 |
| Unusual country | +30 |
| Impossible travel | +35 |
| Three or more failures in a short period | +30 |

## Project Purpose

This project demonstrates Python scripting, CSV processing, security-focused thinking, rule-based detection, data analysis, and report generation.

## Author

Muhammed Abbas

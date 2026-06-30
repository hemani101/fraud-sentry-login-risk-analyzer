import argparse
import csv
from dataclasses import dataclass
from typing import Dict, List, Tuple

TRUSTED_COUNTRIES = {"Australia"}

@dataclass
class RiskResult:
    score: int
    level: str
    reasons: List[str]


def parse_bool(value: str) -> bool:
    return value.strip().lower() in {"true", "1", "yes", "y"}


def calculate_risk(row: Dict[str, str]) -> RiskResult:
    score = 0
    reasons: List[str] = []

    status = row["status"].strip().lower()
    country = row["country"].strip()
    is_new_device = parse_bool(row["is_new_device"])
    is_vpn = parse_bool(row["is_vpn"])
    minutes_since_last_login = int(row["minutes_since_last_login"])
    km_from_last_login = float(row["km_from_last_login"])
    failed_attempts_15m = int(row["failed_attempts_15m"])

    if status == "failed":
        score += 20
        reasons.append("failed login")

    if is_new_device:
        score += 25
        reasons.append("new device")

    if is_vpn:
        score += 25
        reasons.append("vpn/proxy detected")

    if country not in TRUSTED_COUNTRIES:
        score += 30
        reasons.append("unusual country")

    if minutes_since_last_login <= 60 and km_from_last_login >= 1000:
        score += 35
        reasons.append("impossible travel pattern")

    if failed_attempts_15m >= 3:
        score += 30
        reasons.append("multiple failed attempts")

    if score >= 75:
        level = "High"
    elif score >= 40:
        level = "Medium"
    else:
        level = "Low"

    return RiskResult(score=score, level=level, reasons=reasons or ["normal login pattern"])


def analyse_logins(input_file: str, output_file: str) -> Tuple[int, int]:
    high_risk_count = 0
    total = 0

    with open(input_file, newline="", encoding="utf-8") as source, open(output_file, "w", newline="", encoding="utf-8") as target:
        reader = csv.DictReader(source)
        fieldnames = list(reader.fieldnames or []) + ["risk_score", "risk_level", "risk_reasons"]
        writer = csv.DictWriter(target, fieldnames=fieldnames)
        writer.writeheader()

        for row in reader:
            result = calculate_risk(row)
            row["risk_score"] = result.score
            row["risk_level"] = result.level
            row["risk_reasons"] = "; ".join(result.reasons)
            writer.writerow(row)
            total += 1
            if result.level == "High":
                high_risk_count += 1

    return total, high_risk_count


def main() -> None:
    parser = argparse.ArgumentParser(description="Fraud Sentry Login Risk Analyzer")
    parser.add_argument("--input", default="sample_logins.csv", help="Input CSV file")
    parser.add_argument("--output", default="risk_report.csv", help="Output CSV report")
    args = parser.parse_args()

    total, high_risk = analyse_logins(args.input, args.output)
    print(f"Analysed {total} login events")
    print(f"High-risk events: {high_risk}")
    print(f"Report saved to {args.output}")


if __name__ == "__main__":
    main()

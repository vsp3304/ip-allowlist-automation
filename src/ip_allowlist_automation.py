"""
ip_allowlist_automation.py

Compares an approved IP allowlist (source of truth) against a current live
firewall/proxy configuration export, detects drift in both directions, and
generates a change request summarizing what needs to be added or removed
to bring the live config back in line with the approved list.

Usage:
    python ip_allowlist_automation.py \
        --approved approved_allowlist.csv \
        --current current_config.csv \
        --output change_request.csv \
        --review-warning-days 14
"""

import argparse
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta

import pandas as pd

DATE_FORMAT = "%Y-%m-%d"


@dataclass
class DriftReport:
    unauthorized_entries: list = field(default_factory=list)   # in live config, not approved
    missing_entries: list = field(default_factory=list)        # approved, not in live config
    expiring_entries: list = field(default_factory=list)       # approved, review date approaching/passed

    def has_drift(self) -> bool:
        return bool(self.unauthorized_entries or self.missing_entries or self.expiring_entries)


def load_approved_allowlist(path: str) -> pd.DataFrame:
    df = pd.read_csv(path)
    _validate_columns(
        df,
        {"ip_or_cidr", "owner", "justification", "approved_date", "review_date"},
        path,
    )
    df["ip_or_cidr"] = df["ip_or_cidr"].str.strip()
    return df


def load_current_config(path: str) -> pd.DataFrame:
    df = pd.read_csv(path)
    _validate_columns(df, {"ip_or_cidr", "rule_name"}, path)
    df["ip_or_cidr"] = df["ip_or_cidr"].str.strip()
    return df


def _validate_columns(df: pd.DataFrame, required: set, path: str) -> None:
    missing = required - set(df.columns)
    if missing:
        raise ValueError(f"{path} is missing required column(s): {', '.join(sorted(missing))}")


def detect_drift(
    approved: pd.DataFrame,
    current: pd.DataFrame,
    review_warning_days: int = 14,
    as_of: datetime = None,
) -> DriftReport:
    """
    Compare approved allowlist against the current live config and detect:
      - unauthorized entries (live, not approved)
      - missing entries (approved, not live)
      - expiring entries (approved entries whose review_date is within
        review_warning_days of as_of, or already past)
    """
    as_of = as_of or datetime.now()

    approved_ips = set(approved["ip_or_cidr"])
    current_ips = set(current["ip_or_cidr"])

    report = DriftReport()

    unauthorized_ips = current_ips - approved_ips
    for ip in sorted(unauthorized_ips):
        rule_name = current.loc[current["ip_or_cidr"] == ip, "rule_name"].iloc[0]
        report.unauthorized_entries.append({
            "ip_or_cidr": ip,
            "rule_name": rule_name,
            "action": "REMOVE",
            "reason": "Present in live config but not on approved allowlist",
        })

    missing_ips = approved_ips - current_ips
    for ip in sorted(missing_ips):
        row = approved.loc[approved["ip_or_cidr"] == ip].iloc[0]
        report.missing_entries.append({
            "ip_or_cidr": ip,
            "owner": row["owner"],
            "justification": row["justification"],
            "action": "ADD",
            "reason": "Approved but missing from live config",
        })

    warning_cutoff = as_of + timedelta(days=review_warning_days)
    for _, row in approved.iterrows():
        try:
            review_date = datetime.strptime(str(row["review_date"]), DATE_FORMAT)
        except ValueError:
            continue

        if review_date <= warning_cutoff:
            status = "EXPIRED" if review_date < as_of else "EXPIRING SOON"
            report.expiring_entries.append({
                "ip_or_cidr": row["ip_or_cidr"],
                "owner": row["owner"],
                "review_date": row["review_date"],
                "status": status,
                "action": "REVIEW",
                "reason": f"Approved entry review date is {status.lower()}",
            })

    return report


def write_change_request(report: DriftReport, output_path: str) -> None:
    rows = []
    rows.extend(report.unauthorized_entries)
    rows.extend(report.missing_entries)
    rows.extend(report.expiring_entries)

    if not rows:
        # Still write an (empty) file with headers for downstream automation.
        pd.DataFrame(columns=["ip_or_cidr", "action", "reason"]).to_csv(output_path, index=False)
        return

    df = pd.DataFrame(rows)
    # Normalize column order: shared columns first, then the rest
    lead_cols = [c for c in ["ip_or_cidr", "action", "reason"] if c in df.columns]
    other_cols = [c for c in df.columns if c not in lead_cols]
    df = df[lead_cols + other_cols]
    df.to_csv(output_path, index=False)


def print_summary(report: DriftReport) -> None:
    print("\n=== IP Allowlist Drift Report ===")
    print(f"Unauthorized entries (remove): {len(report.unauthorized_entries)}")
    print(f"Missing entries (add)        : {len(report.missing_entries)}")
    print(f"Expiring/expired entries     : {len(report.expiring_entries)}")

    if not report.has_drift():
        print("\nNo drift detected. Live config matches the approved allowlist.")
        return

    if report.unauthorized_entries:
        print("\n--- Unauthorized (recommend REMOVE) ---")
        for e in report.unauthorized_entries:
            print(f"  {e['ip_or_cidr']:<20} rule: {e['rule_name']}")

    if report.missing_entries:
        print("\n--- Missing (recommend ADD) ---")
        for e in report.missing_entries:
            print(f"  {e['ip_or_cidr']:<20} owner: {e['owner']}")

    if report.expiring_entries:
        print("\n--- Review Needed ---")
        for e in report.expiring_entries:
            print(f"  {e['ip_or_cidr']:<20} status: {e['status']:<14} review_date: {e['review_date']}")


def main():
    parser = argparse.ArgumentParser(description="IP allowlist drift detection and change request generator")
    parser.add_argument("--approved", required=True, help="Path to approved allowlist CSV")
    parser.add_argument("--current", required=True, help="Path to current live config export CSV")
    parser.add_argument("--output", default="change_request.csv", help="Path to write the change request CSV")
    parser.add_argument(
        "--review-warning-days",
        type=int,
        default=14,
        help="Flag approved entries as 'expiring soon' if review date is within this many days",
    )
    args = parser.parse_args()

    try:
        approved = load_approved_allowlist(args.approved)
        current = load_current_config(args.current)
    except (FileNotFoundError, ValueError) as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)

    report = detect_drift(approved, current, review_warning_days=args.review_warning_days)
    write_change_request(report, args.output)
    print_summary(report)
    print(f"\nChange request written to: {args.output}")


if __name__ == "__main__":
    main()

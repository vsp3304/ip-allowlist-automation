"""
Unit tests for ip_allowlist_automation.py
Run with: python -m pytest tests/
"""

import sys
from datetime import datetime
from pathlib import Path

import pandas as pd
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from ip_allowlist_automation import (
    detect_drift,
    write_change_request,
)


@pytest.fixture
def approved_df():
    return pd.DataFrame([
        {
            "ip_or_cidr": "203.0.113.10/32",
            "owner": "Vendor Integration Team",
            "justification": "SFTP partner feed",
            "approved_date": "2026-01-15",
            "review_date": "2026-07-15",
        },
        {
            "ip_or_cidr": "203.0.113.20/32",
            "owner": "Data Team",
            "justification": "Analytics export endpoint",
            "approved_date": "2025-06-01",
            "review_date": "2026-06-01",  # expired relative to as_of below
        },
        {
            "ip_or_cidr": "198.51.100.5/32",
            "owner": "Security Team",
            "justification": "Vendor scanning IP",
            "approved_date": "2026-05-01",
            "review_date": "2026-06-25",  # expiring soon relative to as_of below
        },
    ])


@pytest.fixture
def current_df():
    return pd.DataFrame([
        {"ip_or_cidr": "203.0.113.10/32", "rule_name": "allow-vendor-sftp"},
        {"ip_or_cidr": "198.51.100.5/32", "rule_name": "allow-security-scan"},
        {"ip_or_cidr": "192.0.2.99/32", "rule_name": "legacy-unknown-rule"},
        # Note: 203.0.113.20/32 (Data Team) is approved but absent here -> missing entry
    ])


def test_detects_unauthorized_entry(approved_df, current_df):
    report = detect_drift(approved_df, current_df, as_of=datetime(2026, 6, 20))
    unauthorized_ips = [e["ip_or_cidr"] for e in report.unauthorized_entries]
    assert "192.0.2.99/32" in unauthorized_ips
    assert len(report.unauthorized_entries) == 1


def test_detects_missing_entry(approved_df, current_df):
    report = detect_drift(approved_df, current_df, as_of=datetime(2026, 6, 20))
    missing_ips = [e["ip_or_cidr"] for e in report.missing_entries]
    assert "203.0.113.20/32" in missing_ips
    assert len(report.missing_entries) == 1


def test_detects_expired_entry(approved_df, current_df):
    report = detect_drift(approved_df, current_df, as_of=datetime(2026, 6, 20))
    expired = [e for e in report.expiring_entries if e["ip_or_cidr"] == "203.0.113.20/32"]
    assert len(expired) == 1
    assert expired[0]["status"] == "EXPIRED"


def test_detects_expiring_soon_entry(approved_df, current_df):
    report = detect_drift(
        approved_df, current_df, review_warning_days=14, as_of=datetime(2026, 6, 20)
    )
    expiring = [e for e in report.expiring_entries if e["ip_or_cidr"] == "198.51.100.5/32"]
    assert len(expiring) == 1
    assert expiring[0]["status"] == "EXPIRING SOON"


def test_no_false_positive_for_fully_valid_entry(approved_df, current_df):
    report = detect_drift(approved_df, current_df, as_of=datetime(2026, 6, 20))
    # 203.0.113.10/32 is approved, present, and not near its review date -> should not appear anywhere
    all_flagged_ips = (
        [e["ip_or_cidr"] for e in report.unauthorized_entries]
        + [e["ip_or_cidr"] for e in report.missing_entries]
        + [e["ip_or_cidr"] for e in report.expiring_entries]
    )
    assert "203.0.113.10/32" not in all_flagged_ips


def test_has_drift_true_when_issues_present(approved_df, current_df):
    report = detect_drift(approved_df, current_df, as_of=datetime(2026, 6, 20))
    assert report.has_drift() is True


def test_has_drift_false_when_clean():
    approved = pd.DataFrame([{
        "ip_or_cidr": "203.0.113.10/32",
        "owner": "Team A",
        "justification": "test",
        "approved_date": "2026-01-01",
        "review_date": "2027-01-01",
    }])
    current = pd.DataFrame([{"ip_or_cidr": "203.0.113.10/32", "rule_name": "rule-a"}])
    report = detect_drift(approved, current, as_of=datetime(2026, 6, 20))
    assert report.has_drift() is False


def test_write_change_request_creates_expected_columns(approved_df, current_df, tmp_path):
    report = detect_drift(approved_df, current_df, as_of=datetime(2026, 6, 20))
    output_path = tmp_path / "change_request.csv"
    write_change_request(report, str(output_path))

    result_df = pd.read_csv(output_path)
    assert "ip_or_cidr" in result_df.columns
    assert "action" in result_df.columns
    assert "reason" in result_df.columns
    assert len(result_df) == (
        len(report.unauthorized_entries) + len(report.missing_entries) + len(report.expiring_entries)
    )


def test_write_change_request_handles_no_drift(tmp_path):
    from ip_allowlist_automation import DriftReport
    empty_report = DriftReport()
    output_path = tmp_path / "change_request.csv"
    write_change_request(empty_report, str(output_path))

    result_df = pd.read_csv(output_path)
    assert result_df.empty

# IP Allowlist Automation

A Python tool that detects drift between an approved IP allowlist and a firewall/proxy's actual current configuration, and generates a structured change request for what needs to be added or removed.

## Summary

Manually reconciling an approved allowlist against live firewall/proxy rules doesn't scale and is easy to get wrong — entries get added for one-off needs and never removed, or approved entries silently fall out of the live config. This tool compares a source-of-truth allowlist against an exported current-state config, flags drift in both directions, and outputs a change request file ready to attach to a change-control ticket.

## What it does

- Loads the approved allowlist (source of truth, with owner/justification metadata)
- Loads the current live configuration export
- Flags:
  - **Unauthorized entries** — present in the live config but not on the approved allowlist
  - **Missing entries** — approved but not present in the live config
  - **Expiring entries** — approved entries past (or near) their review date
- Generates a change request file summarizing additions/removals needed to bring the live config back in line with the approved list

## Repo contents

- [`src/ip_allowlist_automation.py`](./src/ip_allowlist_automation.py) — core logic
- [`tests/test_ip_allowlist_automation.py`](./tests/test_ip_allowlist_automation.py) — unit tests
- [`config/allowlist_config.example.yaml`](./config/allowlist_config.example.yaml) — example config (review window, output format)
- `requirements.txt` — dependencies

## Usage

```bash
pip install -r requirements.txt
python src/ip_allowlist_automation.py \
    --approved sample_data/approved_allowlist.csv \
    --current sample_data/current_config.csv \
    --output change_request.csv
```

Run the tests:

```bash
python -m pytest tests/
```

### Input format

`approved_allowlist.csv`:
```
ip_or_cidr,owner,justification,approved_date,review_date
203.0.113.10/32,Vendor Integration Team,SFTP partner feed,2026-01-15,2026-07-15
```

`current_config.csv`:
```
ip_or_cidr,rule_name
203.0.113.10/32,allow-vendor-sftp
198.51.100.0/24,legacy-test-rule
```

## Tools

Python, firewall/proxy config exports (Zscaler/Cisco-style allowlist formats), ServiceNow (change requests)

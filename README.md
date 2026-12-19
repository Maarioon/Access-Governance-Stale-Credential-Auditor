# Access-Governance-Stale-Credential-Auditor

> **New here? Start with the [step-by-step guide](docs/STEP-BY-STEP.md)** and the **[hands-on walkthrough](docs/WALKTHROUGH.md).** The guide walks through prerequisites, setup, building each component, deploying, verifying, troubleshooting and adapting the project to your own.

A scheduled auditor for IAM hygiene. Once a day it reads the IAM credential report and role last-used data, applies a small set of rules, writes a dated report to S3 and sends **HIGH** findings to an SNS security topic.

![Architecture](docs/architecture.svg)

## Rules

| Rule | Severity | Default |
|---|---|---|
| `ACCESS_KEY_OLD` | HIGH (>90 d) | `MAX_KEY_AGE_DAYS=90` |
| `ACCESS_KEY_UNUSED` | MEDIUM | Active key never used or unused for 90 d |
| `CONSOLE_USER_NO_MFA` | HIGH | Password enabled and MFA not active |
| `ROOT_ACCESS_KEY` | HIGH | Root has an active access key |
| `ROOT_NO_MFA` | HIGH | Root account without MFA |
| `ROLE_UNUSED` | MEDIUM | Role not used for 60 d (`MAX_ROLE_IDLE_DAYS`) or never used and older than 60 d |

Service-linked roles and roles listed in `ROLE_ALLOWLIST` (break-glass roles) are skipped.

## Remediation

Off by default. With `AUTO_REMEDIATE=true` the Lambda **deactivates** (never deletes) access keys that breach `ACCESS_KEY_OLD`, and records the action in the report. Everything else is report-only because disabling a role or a console user without an owner conversation causes outages.

## Output

`s3://<report-bucket>/reports/YYYY/MM/DD/findings.json` and `findings.csv`, plus a `summary` block (counts by rule and severity). The bucket is versioned, encrypted and blocks public access.

## Layout

```
auditor/rules.py     pure rule functions (no AWS calls)
auditor/handler.py   Lambda entry: collect -> evaluate -> write -> notify -> remediate
terraform/           Lambda, EventBridge schedule, S3, SNS, IAM
tests/               rule tests with synthetic credential reports
docs/runbooks/       leaked-key response and screenshots
```

## Deploy

```bash
cd terraform
terraform init
terraform apply -var alert_email=secops@example.com
# optional: -var auto_remediate=true
```

Run on demand: `aws lambda invoke --function-name iam-access-auditor out.json`.

## Test

```bash
pip install -r tests/requirements.txt
pytest -q
```

## Evidence from a live account

| | |
|---|---|
| ![IAM users listing](docs/screenshots/01-list-users.png) | Inventory of IAM users, including a CI deploy bot created on 2026-12-03 - a typical audit target. |
| ![Last accessed](docs/screenshots/02-last-accessed-services.png) | Console *Last accessed* tab for the deploy bot: most allowed services show "not accessed in the tracking period", which is the signal to cut permissions. |
| ![Region listing](docs/screenshots/03-describe-regions-with-leaked-credentials.png) | Using the leaked test key from the drill to enumerate regions (see runbook). |

Account identifiers appearing in captured output belong to a sandbox account.

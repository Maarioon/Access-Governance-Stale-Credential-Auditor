# Hands-on walkthrough: audit IAM for stale and risky credentials

Access reviews fail when they are manual and rare. This project turns the review into a daily job: a Lambda downloads the IAM **credential report**, checks every user and role against explicit rules, writes the findings to an encrypted S3 bucket as JSON and CSV, alerts on HIGH findings, and can optionally deactivate stale access keys. You will run the rules offline first, then deploy it.

Time: about 75 minutes. You need Python 3.11+, and for the deploy part an AWS **lab** account, Terraform and the AWS CLI.

---

## Step 1. Install and run the tests

```powershell
git clone https://github.com/Maarioon/Access-Governance-Stale-Credential-Auditor.git
cd Access-Governance-Stale-Credential-Auditor
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install boto3 pytest
pytest -q
```

The design splits the code in two on purpose:

- `auditor/rules.py` is **pure**: it takes parsed data and `now`, and returns findings. No AWS, no clock reads except in one tiny helper. This is what the tests exercise.
- `auditor/handler.py` is the thin AWS shell: collect, evaluate, write, notify, optionally remediate.

Whenever you build automation that judges security state, keep the judgement in pure functions like this. You can test every edge case in milliseconds.

---

## Step 2. See the rules produce findings (offline, no AWS)

IAM's credential report is a CSV with one row per user. Paste this into a Python shell started in the repo (this is the exact experiment that produced the output below):

```python
from datetime import datetime, timezone
from auditor import rules

csv_text = """user,password_enabled,mfa_active,access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,access_key_2_active
<root_account>,not_supported,false,true,2024-01-01T00:00:00+00:00,N/A,false
alice,true,false,true,2024-01-10T00:00:00+00:00,2024-02-01T00:00:00+00:00,false
bob,false,false,true,2025-05-01T00:00:00+00:00,2025-05-20T00:00:00+00:00,false
"""
now = datetime(2025, 6, 1, tzinfo=timezone.utc)
findings = rules.sort_findings(rules.evaluate_users(rules.parse_report(csv_text), now, 90))
for f in findings:
    print(f.severity, f.rule, f.resource, "|", f.detail)
print(rules.summarize(findings))
```

Output from a real run:

```text
HIGH ACCESS_KEY_OLD alice/access_key_1 | key is 508 days old (limit 90)
HIGH CONSOLE_USER_NO_MFA alice | console password enabled without MFA
HIGH ROOT_ACCESS_KEY <root_account> | root account has an active access key
HIGH ROOT_NO_MFA <root_account> | root account has no MFA
MEDIUM ACCESS_KEY_UNUSED alice/access_key_1 | not used for 486 days
{'total': 5, 'by_severity': {'HIGH': 4, 'MEDIUM': 1}, 'by_rule': {...}}
```

Read the result against the code in `evaluate_users`:

| Rule | Severity | Meaning |
|---|---|---|
| `ROOT_ACCESS_KEY` | HIGH | The root user must never have an access key |
| `ROOT_NO_MFA` | HIGH | Root without MFA is the most valuable target in the account |
| `CONSOLE_USER_NO_MFA` | HIGH | Console password enabled but no MFA device |
| `ACCESS_KEY_OLD` | HIGH | Active key older than `max_key_age` days (default 90); `age` comes from `access_key_N_last_rotated` |
| `ACCESS_KEY_UNUSED` | MEDIUM | Active key never used, or not used for more than the limit |

Notice **bob passes everything**: his key is 31 days old and was used 12 days ago, and he has no console password so MFA is not required for console. A good audit rule set produces few, actionable findings.

Role findings come from `evaluate_roles`: IAM roles idle longer than `max_idle` days (default 60) are flagged, using `RoleLastUsed` when present and the creation date otherwise. Roles under `/aws-service-role/` and names in the allow-list are skipped, because AWS manages the former and you vouch for the latter.

Exercise: make `bob` fail by changing his `last_rotated` to `2024-01-01`; predict the finding, run it, and check.

---

## Step 3. Read the Lambda handler line by line

`lambda_handler` runs this pipeline:

1. `_credential_report(iam)` calls `generate_credential_report` and polls up to 20 times, 2 seconds apart, until the state is `COMPLETE`, then reads the CSV. (The report is generated asynchronously; polling is required.)
2. `rules.parse_report` turns the CSV bytes into rows.
3. `_roles(iam)` pages through `list_roles` and calls `get_role` for each to obtain `RoleLastUsed`, which `list_roles` does not return.
4. `evaluate_users` + `evaluate_roles`, then `sort_findings` so HIGH comes first.
5. Optional remediation: only when `AUTO_REMEDIATE=true`. `_remediate` handles **only** `ACCESS_KEY_OLD`, finds the matching active key for the user, and sets it `Inactive` (not deleted, so it can be turned back on if something breaks). Every other rule is report-only.
6. Writes `reports/YYYY/MM/DD/findings.json` and `findings.csv` to the report bucket.
7. If any HIGH finding exists, publishes an SNS message (the handler builds a short summary).

Thresholds come from environment variables: `MAX_KEY_AGE_DAYS` (90), `MAX_ROLE_IDLE_DAYS` (60), `ROLE_ALLOWLIST` (comma-separated role names) and `AUTO_REMEDIATE` (`false`). Defaults are safe: report only.

---

## Step 4. Read the infrastructure

`terraform/main.tf` creates, in this order:

| Resource | Why it exists |
|---|---|
| `aws_s3_bucket.reports` named `iam-audit-reports-<account-id>` | Findings storage; account ID in the name makes it unique |
| Versioning, AES256 encryption, public access block, lifecycle (expire `reports/` after 400 days) | History, encryption at rest, no public exposure, bounded storage |
| `aws_sns_topic.security` (`iam-audit-high-findings`) | HIGH alerts |
| `aws_cloudwatch_log_group.auditor`, `aws_iam_role.auditor` and its policy | Log retention, and least-privilege role for the function |
| `aws_lambda_function.auditor` | The auditor, configured through the environment variables above |
| `aws_cloudwatch_event_rule.daily` + target + `aws_lambda_permission.daily` | Runs it on `var.schedule`; the permission lets EventBridge invoke the function |

The role should only be able to read IAM metadata (`iam:GenerateCredentialReport`, `GetCredentialReport`, `ListRoles`, `GetRole`, access-key listing), write to the one bucket, and publish to the one topic. Read `aws_iam_role_policy.auditor` and check that you agree; if you enable auto-remediation it additionally needs `iam:UpdateAccessKey`.

---

## Step 5. Deploy

```powershell
cd terraform
terraform init
terraform validate
terraform plan -out tfplan        # read it: every line should be a create
aws sts get-caller-identity       # confirm the lab account
terraform apply tfplan
```

Subscribe your email to the SNS topic (console or `aws sns subscribe`) and confirm the message.

## Step 6. Run it now instead of waiting for the schedule

```powershell
aws lambda invoke --function-name <function-name-from-state> out.json
Get-Content out.json
aws s3 ls s3://iam-audit-reports-<account-id>/reports/ --recursive
aws s3 cp s3://iam-audit-reports-<account-id>/reports/<date>/findings.csv .
```

Open the CSV in a spreadsheet: this is the artefact an access-review meeting works from. Fix a real finding (rotate a key, enable MFA), invoke again, and watch the finding disappear.

---

## Step 7. Turn on remediation safely

Do it in two phases:

1. **Weeks 1 to 2: report only.** Tell key owners; confirm the findings are right.
2. Set `auto_remediate = true` in your tfvars, apply, and re-run. Only keys older than the limit are deactivated. Keep the allow-list for service roles you cannot change yet.

Rollback is `aws iam update-access-key --status Active ...` for a key you deactivated by mistake.

## Step 8. Clean up

```powershell
terraform destroy
```

Empty the report bucket (all versions) first if destroy complains it is not empty.

## Make it yours

- Tighten `MAX_KEY_AGE_DAYS` to 60 or 45 once teams are used to it.
- Add rules: users in no group, wildcard admin policies, unused permissions via IAM Access Analyzer.
- Fan out to Slack by subscribing a small Lambda to the SNS topic.
- Run it in every account of an organisation by deploying the same stack through a StackSet.

# Access-Governance-Stale-Credential-Auditor: step-by-step guide

> Follow this document from top to bottom and you will have the whole project running on your own machine, understand every moving part, and know exactly what to change to build your own version. Commands are given for **Windows PowerShell** and for **macOS / Linux (bash)** wherever they differ.

## Contents

1. [What you are building](#what-you-are-building)
2. [Prerequisites](#prerequisites)
3. [Get the code](#get-the-code)
4. [Project map: what every file is for](#project-map-what-every-file-is-for)
5. [Set up your local environment](#set-up-your-local-environment)
6. [Build and understand it, step by step](#build-and-understand-it-step-by-step)
7. [Deploy the infrastructure](#deploy-the-infrastructure)
8. [Verify it works](#verify-it-works)
9. [How the CI pipeline protects you](#how-the-ci-pipeline-protects-you)
10. [Make it your own](#make-it-your-own)
11. [Troubleshooting](#troubleshooting)
12. [Clean up](#clean-up)
13. [Further reading](#further-reading)

## What you are building

A scheduled auditor for IAM hygiene. Once a day it reads the IAM credential report and role last-used data, applies a small set of rules, writes a dated report to S3 and sends **HIGH** findings to an SNS security topic.

![Architecture](architecture.svg)

*Figure 1: the architecture you will assemble. The same diagram, with a written walkthrough of every box and arrow, is in [architecture.md](architecture.md).*

| | |
|---|---|
| Difficulty | Intermediate |
| Time to reproduce | 3 to 5 hours including cloud deployment |
| What you need | Git, Python 3.11+, Terraform 1.5+, AWS CLI v2 |
| Cloud cost | Deploying the Terraform creates billable AWS resources; see [Clean up](#clean-up). Running the tests costs nothing. |

**How much has been verified.** The unit tests pass (12 tests on the last run). `terraform validate` passes for the Terraform in this repo, but it has **not** been applied to a real AWS account by the author, so read the plan carefully before you apply. Anything not listed here is a design described in the documentation rather than something measured.

## Prerequisites

Install each tool below, then run its check command. Every check should print a version number rather than an error.

| Tool | Windows (PowerShell) | macOS (Homebrew) | Check |
|---|---|---|---|
| Git | `winget install --id Git.Git -e` | `brew install git` | `git --version` |
| Python 3.12+ | `winget install --id Python.Python.3.12 -e` | `brew install python@3.12` | `python --version` |
| Terraform 1.6.0+ | `winget install --id Hashicorp.Terraform -e` | `brew install hashicorp/tap/terraform` | `terraform version` |
| AWS CLI v2 | `winget install --id Amazon.AWSCLI -e` | `brew install awscli` | `aws --version` |

On Linux use your package manager (`apt`, `dnf`, ...) or the vendor's download page for the same tools.

**An AWS account** is also required for the deployment steps. Create one at <https://aws.amazon.com>, then create an IAM user or SSO profile for yourself (do not use the root user for daily work), and configure it:

```bash
aws configure sso        # recommended: short-lived credentials
# or: aws configure         # access key + secret for an IAM user
aws sts get-caller-identity   # prints the account you are about to change
```
Always run that last command before `terraform apply`. It prints the account ID and ARN that Terraform will act on. **Never paste that account ID into a public repository, issue or screenshot.**

## Get the code

```bash
git clone https://github.com/Maarioon/Access-Governance-Stale-Credential-Auditor.git
cd Access-Governance-Stale-Credential-Auditor
```
Look around before you run anything:

```bash
ls            # macOS / Linux
dir           # Windows
```
## Project map: what every file is for

| Path | What it is |
|---|---|
| `.editorconfig` | Editor formatting rules |
| `.github/workflows/ci.yml` | GitHub Actions pipeline (lint, test, validate on every push and pull request) |
| `.gitignore` | Files Git must never track (virtualenvs, state, secrets) |
| `LICENSE` | MIT license |
| `README.md` | Project overview |
| `auditor/__init__.py` | Package marker |
| `auditor/handler.py` | Lambda entry point: collect -> evaluate -> write -> notify -> (optionally) remediate. |
| `auditor/rules.py` | Pure rule evaluation over IAM credential-report rows and role metadata. |
| `docs/architecture.md` | Documentation |
| `docs/architecture.svg` | Architecture diagram (vector) |
| `docs/runbooks/leaked-access-key.md` | Documentation |
| `terraform/.terraform.lock.hcl` | Pinned provider checksums (commit this file) |
| `terraform/main.tf` | Terraform configuration (14 resources, 2 outputs) |
| `terraform/variables.tf` | Terraform configuration (5 variables) |
| `terraform/versions.tf` | Terraform and provider version pins |
| `tests/conftest.py` | pytest configuration so tests can import the project from the repo root |
| `tests/requirements.txt` | Python dependencies |
| `tests/test_rules.py` | Unit tests (12 test functions) |
| `docs/screenshots/*.png` | 5 screenshots of the working system (account identifiers are blurred) |

## Set up your local environment

**Step 1. Create an isolated Python environment** so this project's packages do not mix with anything else on your machine.

Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```
If PowerShell refuses to run the script, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once and retry.

macOS / Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
```
Your prompt now starts with `(.venv)`. Everything you install from here stays inside this folder.

**Step 2. Install the dependencies.**

```bash
pip install pytest
```
**Step 3. Run the tests.** This is the quickest way to prove your environment is correct.

```bash
python -m pytest -v
```
What you should see: every test line ending in `PASSED`, and a final summary like:

```text
12 passed, 1 warning in 0.10s
```
## Build and understand it, step by step

This is the heart of the guide. Each step explains **what** you are building, **why** it is designed that way, and shows the real code from this repository so you can copy the approach for your own project.

### Step 1. Lambda entry point: collect -> evaluate -> write -> notify -> (optionally) remediate.

**What and why.** Lambda entry point: collect -> evaluate -> write -> notify -> (optionally) remediate.

**Files for this step:** `auditor/handler.py`

`auditor/handler.py` explained: Lambda entry point: collect -> evaluate -> write -> notify -> (optionally) remediate.

| Name | Kind | Signature | Notes |
|---|---|---|---|
| `_credential_report` | def | `(iam) -> bytes` | Raises: `TimeoutError('credential report not ready')` |
| `_roles` | def | `(iam) -> list[dict]` | see source |
| `_remediate` | def | `(iam, findings)` | see source |
| `lambda_handler` | def | `(event=None, _ctx=None)` | see source |

**Reading guide.** Read the code in this order; each entry says what the function takes, what it decides, what it calls and what it gives back, so you can follow the logic before reading the lines.

- `_credential_report` (line 22)
  - **Takes** `iam`
  - **Decides on** `iam.generate_credential_report()['State'] == 'COMPLETE'`
  - **Calls** `TimeoutError`, `sleep`, `generate_credential_report`, `get_credential_report`
  - **Returns** `iam.get_credential_report()['Content']`
  - **Raises** `TimeoutError('credential report not ready')`
- `_roles` (line 30)
  - **Takes** `iam`
  - **Calls** `paginate`, `get_paginator`, `get_role`
  - **Returns** `out`
- `_remediate` (line 45)
  - **Takes** `iam`, `findings`
  - **Decides on** `f.rule != 'ACCESS_KEY_OLD'`; `len(active) >= n`
  - **Calls** `list_access_keys`, `update_access_key`, `rsplit`
  - **Returns** `done`
- `lambda_handler` (line 60)
  - **Takes** `event`, `_ctx`
  - **Decides on** `high and os.environ.get('ALERT_TOPIC_ARN')`
  - **Calls** `utcnow`, `parse_report`, `sort_findings`, `put_object`, `info`, `client`, `_credential_report`, `_remediate`
  - **Returns** `body['summary']`

<details>
<summary><code>auditor/handler.py</code> (94 lines) &mdash; click to read the full file</summary>

```python
"""Lambda entry point: collect -> evaluate -> write -> notify -> (optionally) remediate."""
from __future__ import annotations

import json
import logging
import os
import time

import boto3

from auditor import rules

log = logging.getLogger()
log.setLevel(logging.INFO)

MAX_KEY_AGE = int(os.environ.get("MAX_KEY_AGE_DAYS", "90"))
MAX_ROLE_IDLE = int(os.environ.get("MAX_ROLE_IDLE_DAYS", "60"))
ALLOWLIST = frozenset(filter(None, os.environ.get("ROLE_ALLOWLIST", "").split(",")))
AUTO_REMEDIATE = os.environ.get("AUTO_REMEDIATE", "false").lower() == "true"


def _credential_report(iam) -> bytes:
    for _ in range(20):
        if iam.generate_credential_report()["State"] == "COMPLETE":
            return iam.get_credential_report()["Content"]
        time.sleep(2)
    raise TimeoutError("credential report not ready")


def _roles(iam) -> list[dict]:
    out = []
    for page in iam.get_paginator("list_roles").paginate():
        for r in page["Roles"]:
            detail = iam.get_role(RoleName=r["RoleName"])["Role"]
            out.append({
                "RoleName": r["RoleName"],
                "Arn": r["Arn"],
                "Path": r.get("Path", "/"),
                "CreateDate": r["CreateDate"],
                "LastUsedDate": detail.get("RoleLastUsed", {}).get("LastUsedDate"),
            })
    return out


def _remediate(iam, findings):
    done = []
    for f in findings:
        if f.rule != "ACCESS_KEY_OLD":
            continue
        user = f.resource.split("/")[0]
        n = int(f.resource.rsplit("_", 1)[1])
        keys = iam.list_access_keys(UserName=user)["AccessKeyMetadata"]
        active = [k for k in sorted(keys, key=lambda k: k["CreateDate"]) if k["Status"] == "Active"]
        if len(active) >= n:
            iam.update_access_key(UserName=user, AccessKeyId=active[n - 1]["AccessKeyId"], Status="Inactive")
            done.append(f.resource)
    return done


def lambda_handler(event=None, _ctx=None):
    iam, s3, sns = boto3.client("iam"), boto3.client("s3"), boto3.client("sns")
    now = rules.utcnow()

    rows = rules.parse_report(_credential_report(iam))
    findings = rules.sort_findings(
        rules.evaluate_users(rows, now, MAX_KEY_AGE)
        + rules.evaluate_roles(_roles(iam), now, MAX_ROLE_IDLE, ALLOWLIST)
    )

    remediated = _remediate(iam, findings) if AUTO_REMEDIATE else []
    body = {
        "generated_at": now.isoformat(),
        "summary": rules.summarize(findings),
        "auto_remediate": AUTO_REMEDIATE,
        "remediated": remediated,
        "findings": [f.as_dict() for f in findings],
    }

    prefix = f"reports/{now:%Y/%m/%d}"
    bucket = os.environ["REPORT_BUCKET"]
    s3.put_object(Bucket=bucket, Key=f"{prefix}/findings.json", Body=json.dumps(body, indent=2).encode(), ContentType="application/json")
    s3.put_object(Bucket=bucket, Key=f"{prefix}/findings.csv", Body=rules.to_csv(findings).encode(), ContentType="text/csv")

    high = [f for f in findings if f.severity == "HIGH"]
    if high and os.environ.get("ALERT_TOPIC_ARN"):
        lines = [f"{f.rule}  {f.resource}  {f.detail}" for f in high[:50]]
        extra = f"\n... and {len(high) - 50} more" if len(high) > 50 else ""
        sns.publish(
            TopicArn=os.environ["ALERT_TOPIC_ARN"],
            Subject=f"IAM audit: {len(high)} HIGH finding(s)",
            Message="\n".join(lines) + extra + f"\n\nFull report: s3://{bucket}/{prefix}/findings.json",
        )
    log.info(json.dumps(body["summary"]))
    return body["summary"]
```

</details>

**Checkpoint 1.** Run `python -m pytest -v` again; the tests that exercise these files must still pass. If a test fails, the failure message names the exact function and the expected value.

### Step 2. Pure rule evaluation over IAM credential-report rows and role metadata.

**What and why.** Pure rule evaluation over IAM credential-report rows and role metadata.

**Files for this step:** `auditor/rules.py`

`auditor/rules.py` explained: Pure rule evaluation over IAM credential-report rows and role metadata.

| Name | Kind | Signature | Notes |
|---|---|---|---|
| `Finding` | class | `` | Methods: `as_dict` |
| `parse_report` | def | `(content: bytes | str) -> list[dict]` | see source |
| `_ts` | def | `(value: str | None)` | see source |
| `_age_days` | def | `(value, now)` | see source |
| `evaluate_users` | def | `(rows: list[dict], now: datetime, max_key_age: int=90) -> list[Finding]` | see source |
| `evaluate_roles` | def | `(roles: list[dict], now: datetime, max_idle: int=60, allowlist: frozenset=frozenset()) -> list[Finding]` | roles: [{'RoleName','Arn','Path','CreateDate','LastUsedDate'|None}] |
| `sort_findings` | def | `(findings: list[Finding]) -> list[Finding]` | see source |
| `summarize` | def | `(findings: list[Finding]) -> dict` | see source |
| `to_csv` | def | `(findings: list[Finding]) -> str` | see source |
| `utcnow` | def | `()` | see source |

**Reading guide.** Read the code in this order; each entry says what the function takes, what it decides, what it calls and what it gives back, so you can follow the logic before reading the lines.

- `Finding.as_dict` (line 19)
  - **Calls** `asdict`
  - **Returns** `asdict(self)`
- `parse_report` (line 23)
  - **Takes** `content` (`bytes | str`)
  - **Calls** `decode`, `DictReader`, `StringIO`
  - **Returns** `list(csv.DictReader(io.StringIO(text)))`
- `_ts` (line 28)
  - **Takes** `value` (`str | None`)
  - **Decides on** `not value or value in {'N/A', 'no_information', 'not_supported'}`
  - **Calls** `fromisoformat`, `replace`
  - **Returns** `datetime.fromisoformat(value.replace('Z', '+00:00'))`; `None`
- `_age_days` (line 34)
  - **Takes** `value`, `now`
  - **Calls** `_ts`
  - **Returns** `None if t is None else (now - t).days`
- `evaluate_users` (line 39)
  - **Takes** `rows` (`list[dict]`), `now` (`datetime`), `max_key_age` (`int`)
  - **Decides on** `is_root`; `r.get('password_enabled') == 'true' and r.get('mfa_active') != 'true'`; `r.get('access_key_1_active') == 'true' or r.get('access_key_2_active') == 'true'`; `r.get('mfa_active') != 'true'`
  - **Calls** `_age_days`, `Finding`
  - **Returns** `out`
- `evaluate_roles` (line 70): roles: [{'RoleName','Arn','Path','CreateDate','LastUsedDate'|None}]
  - **Takes** `roles` (`list[dict]`), `now` (`datetime`), `max_idle` (`int`), `allowlist` (`frozenset`)
  - **Decides on** `role.get('Path', '/').startswith('/aws-service-role/') or name in allowlist`; `idle > max_idle`
  - **Calls** `frozenset`, `Finding`
  - **Returns** `out`
- `sort_findings` (line 85)
  - **Takes** `findings` (`list[Finding]`)
  - **Returns** `sorted(findings, key=lambda f: (SEV_ORDER[f.severity], f.rule, f.resou`
- `summarize` (line 89)
  - **Takes** `findings` (`list[Finding]`)
  - **Returns** `{'total': len(findings), 'by_severity': by_sev, 'by_rule': by_rule}`
- `to_csv` (line 98)
  - **Takes** `findings` (`list[Finding]`)
  - **Calls** `StringIO`, `DictWriter`, `writeheader`, `getvalue`, `writerow`
  - **Returns** `buf.getvalue()`
- `utcnow` (line 107)
  - **Calls** `now`
  - **Returns** `datetime.now(timezone.utc)`

<details>
<summary><code>auditor/rules.py</code> (108 lines) &mdash; click to read the full file</summary>

```python
"""Pure rule evaluation over IAM credential-report rows and role metadata."""
from __future__ import annotations

import csv
import io
from dataclasses import asdict, dataclass
from datetime import datetime, timezone

SEV_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}


@dataclass
class Finding:
    rule: str
    severity: str
    resource: str
    detail: str

    def as_dict(self):
        return asdict(self)


def parse_report(content: bytes | str) -> list[dict]:
    text = content.decode() if isinstance(content, bytes) else content
    return list(csv.DictReader(io.StringIO(text)))


def _ts(value: str | None):
    if not value or value in {"N/A", "no_information", "not_supported"}:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _age_days(value, now):
    t = _ts(value)
    return None if t is None else (now - t).days


def evaluate_users(rows: list[dict], now: datetime, max_key_age: int = 90) -> list[Finding]:
    out: list[Finding] = []
    for r in rows:
        user = r["user"]
        is_root = user == "<root_account>"

        if is_root:
            if r.get("access_key_1_active") == "true" or r.get("access_key_2_active") == "true":
                out.append(Finding("ROOT_ACCESS_KEY", "HIGH", user, "root account has an active access key"))
            if r.get("mfa_active") != "true":
                out.append(Finding("ROOT_NO_MFA", "HIGH", user, "root account has no MFA"))
            continue

        if r.get("password_enabled") == "true" and r.get("mfa_active") != "true":
            out.append(Finding("CONSOLE_USER_NO_MFA", "HIGH", user, "console password enabled without MFA"))

        for n in ("1", "2"):
            if r.get(f"access_key_{n}_active") != "true":
                continue
            age = _age_days(r.get(f"access_key_{n}_last_rotated"), now)
            res = f"{user}/access_key_{n}"
            if age is not None and age > max_key_age:
                out.append(Finding("ACCESS_KEY_OLD", "HIGH", res, f"key is {age} days old (limit {max_key_age})"))
            used = _age_days(r.get(f"access_key_{n}_last_used_date"), now)
            if used is None and (age is None or age > max_key_age):
                out.append(Finding("ACCESS_KEY_UNUSED", "MEDIUM", res, "active key has never been used"))
            elif used is not None and used > max_key_age:
                out.append(Finding("ACCESS_KEY_UNUSED", "MEDIUM", res, f"not used for {used} days"))
    return out


def evaluate_roles(roles: list[dict], now: datetime, max_idle: int = 60, allowlist: frozenset = frozenset()) -> list[Finding]:
    """roles: [{'RoleName','Arn','Path','CreateDate','LastUsedDate'|None}]"""
    out: list[Finding] = []
    for role in roles:
        name = role["RoleName"]
        if role.get("Path", "/").startswith("/aws-service-role/") or name in allowlist:
            continue
        last = role.get("LastUsedDate") or role["CreateDate"]
        idle = (now - last).days
        if idle > max_idle:
            how = "never used" if not role.get("LastUsedDate") else f"last used {idle} days ago"
            out.append(Finding("ROLE_UNUSED", "MEDIUM", role["Arn"], f"{how} (limit {max_idle})"))
    return out


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (SEV_ORDER[f.severity], f.rule, f.resource))


def summarize(findings: list[Finding]) -> dict:
    by_rule: dict[str, int] = {}
    by_sev: dict[str, int] = {}
    for f in findings:
        by_rule[f.rule] = by_rule.get(f.rule, 0) + 1
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
    return {"total": len(findings), "by_severity": by_sev, "by_rule": by_rule}


def to_csv(findings: list[Finding]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=["severity", "rule", "resource", "detail"])
    w.writeheader()
    for f in findings:
        w.writerow({"severity": f.severity, "rule": f.rule, "resource": f.resource, "detail": f.detail})
    return buf.getvalue()


def utcnow():
    return datetime.now(timezone.utc)
```

</details>

**Checkpoint 2.** Run `python -m pytest -v` again; the tests that exercise these files must still pass. If a test fails, the failure message names the exact function and the expected value.

### Environment variables this project reads

Set these in the same terminal before running the commands that need them. Never commit real values.

| Variable | Used in |
|---|---|
| `ALERT_TOPIC_ARN` | `auditor/handler.py` |
| `AUTO_REMEDIATE` | `auditor/handler.py` |
| `MAX_KEY_AGE_DAYS` | `auditor/handler.py` |
| `MAX_ROLE_IDLE_DAYS` | `auditor/handler.py` |
| `REPORT_BUCKET` | `auditor/handler.py` |
| `ROLE_ALLOWLIST` | `auditor/handler.py` |

Windows PowerShell:

```powershell
$env:ALERT_TOPIC_ARN = "your-value-here"
$env:AUTO_REMEDIATE = "your-value-here"
$env:MAX_KEY_AGE_DAYS = "your-value-here"
$env:MAX_ROLE_IDLE_DAYS = "your-value-here"
$env:REPORT_BUCKET = "your-value-here"
$env:ROLE_ALLOWLIST = "your-value-here"
```
macOS / Linux:

```bash
export ALERT_TOPIC_ARN="your-value-here"
export AUTO_REMEDIATE="your-value-here"
export MAX_KEY_AGE_DAYS="your-value-here"
export MAX_ROLE_IDLE_DAYS="your-value-here"
export REPORT_BUCKET="your-value-here"
export ROLE_ALLOWLIST="your-value-here"
```
### Commands and notes from the project documentation

These sections come from the project's own README and cover the project-specific commands in the order the author uses them.

**Deploy**

```bash
cd terraform
terraform init
terraform apply -var alert_email=secops@example.com
# optional: -var auto_remediate=true
```

Run on demand: `aws lambda invoke --function-name iam-access-auditor out.json`.

**Test**

```bash
pip install -r tests/requirements.txt
pytest -q
```

## Deploy the infrastructure

> **Read this first.** The commands below create real AWS resources in your account, and some of them cost money while they exist. `terraform plan` is free and changes nothing, so always run it and read it before `apply`. When you finish experimenting run `terraform destroy` (see [Clean up](#clean-up)).

### Terraform root: `terraform`

Files: `main.tf`, `variables.tf`, `versions.tf`. Providers: aws.

**Variables you can set**

| Variable | Type | Default | Meaning |
|---|---|---|---|
| `region` | `string` | `"us-east-1"` | see the file |
| `alert_email` | `string` | `(required)` | see the file |
| `schedule` | `string` | `"cron(0 6 * * ? *)"` | see the file |
| `auto_remediate` | `bool` | `false` | Deactivate (never delete) access keys older than the limit. |
| `role_allowlist` | `list(string)` | `[]` | Role names exempt from the unused-role rule (for example break-glass). |

**Resources it creates and why each exists**

| Resource | Name | Purpose |
|---|---|---|
| `aws_s3_bucket` | `reports` | S3 bucket |
| `aws_s3_bucket_versioning` | `reports` | Turns on object versioning for a bucket |
| `aws_s3_bucket_server_side_encryption_configuration` | `reports` | Default encryption for a bucket |
| `aws_s3_bucket_public_access_block` | `reports` | Blocks all public access to a bucket |
| `aws_s3_bucket_lifecycle_configuration` | `reports` | Lifecycle rules (tiering/expiry) for a bucket |
| `aws_sns_topic` | `security` | SNS topic for fan-out notifications |
| `aws_sns_topic_subscription` | `email` | Subscription that delivers a topic's messages |
| `aws_cloudwatch_log_group` | `auditor` | CloudWatch log group |
| `aws_iam_role` | `auditor` | IAM role that a service or user assumes |
| `aws_iam_role_policy` | `auditor` | Inline permissions attached to a role |
| `aws_lambda_function` | `auditor` | Lambda function |
| `aws_cloudwatch_event_rule` | `daily` | EventBridge rule that matches events or runs on a schedule |
| `aws_cloudwatch_event_target` | `daily` | Target (queue, function, bus) an EventBridge rule delivers to |
| `aws_lambda_permission` | `daily` | Allows another service to invoke a function |

**Outputs printed after apply:** `report_bucket`, `alert_topic_arn`

**Step 1. Move into the folder and download the providers**

```bash
cd terraform
terraform init
```
`init` downloads the provider plugins and prepares the working directory. It is safe to run repeatedly.

**Step 2. Format and validate** (catches typos and wrong argument names without touching AWS)

```bash
terraform fmt -check
terraform validate
```
You should see `Success! The configuration is valid.`

**Step 3. (Optional) override variables.** Create `terraform.tfvars` next to the `.tf` files. It is git-ignored, so values stay private:

```hcl
region = "us-east-1"
alert_email = "CHANGE_ME"
schedule = "cron(0 6 * * ? *)"
auto_remediate = false
role_allowlist = []
```
**Step 4. Preview the changes**

```bash
terraform plan -out tfplan
```
Read the list. `+` means create, `~` update in place, `-` destroy. On a first run you should see only `+` lines. If you see anything you do not understand, stop and ask before continuing.

**Step 5. Apply exactly the plan you reviewed**

```bash
terraform apply tfplan
```
**Step 6. Confirm the result**

```bash
terraform output
terraform state list
```
<details>
<summary><code>terraform/main.tf</code> (192 lines) &mdash; click to read the full file</summary>

```hcl
data "aws_caller_identity" "current" {}

locals {
  bucket_name = "iam-audit-reports-${data.aws_caller_identity.current.account_id}"
}

# ------------------------------------------------------------------ storage + alerts
resource "aws_s3_bucket" "reports" {
  bucket = local.bucket_name
}

resource "aws_s3_bucket_versioning" "reports" {
  bucket = aws_s3_bucket.reports.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "reports" {
  bucket = aws_s3_bucket.reports.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "reports" {
  bucket                  = aws_s3_bucket.reports.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_lifecycle_configuration" "reports" {
  bucket = aws_s3_bucket.reports.id

  rule {
    id     = "expire-old-reports"
    status = "Enabled"

    filter {
      prefix = "reports/"
    }

    expiration {
      days = 400
    }
  }
}

resource "aws_sns_topic" "security" {
  name = "iam-audit-high-findings"
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.security.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# ------------------------------------------------------------------ lambda
data "archive_file" "auditor" {
  type        = "zip"
  source_dir  = "${path.module}/.."
  output_path = "${path.module}/.build/auditor.zip"
  excludes = [
    "terraform", "tests", "docs", ".git", ".github", ".gitignore", ".editorconfig",
    "README.md", "LICENSE", "__pycache__", ".pytest_cache",
  ]
}

resource "aws_cloudwatch_log_group" "auditor" {
  name              = "/aws/lambda/iam-access-auditor"
  retention_in_days = 90
}

data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

data "aws_iam_policy_document" "perms" {
  statement {
    sid = "ReadIam"
    actions = [
      "iam:GenerateCredentialReport",
      "iam:GetCredentialReport",
      "iam:ListRoles",
      "iam:GetRole",
      "iam:ListAccessKeys",
    ]
    resources = ["*"]
  }

  statement {
    sid       = "WriteReports"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.reports.arn}/reports/*"]
  }

  statement {
    sid       = "Notify"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.security.arn]
  }

  statement {
    sid       = "Logs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.auditor.arn}:*"]
  }

  dynamic "statement" {
    for_each = var.auto_remediate ? [1] : []

    content {
      sid       = "DeactivateKeys"
      actions   = ["iam:UpdateAccessKey"]
      resources = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:user/*"]
    }
  }
}

resource "aws_iam_role" "auditor" {
  name               = "iam-access-auditor"
  assume_role_policy = data.aws_iam_policy_document.trust.json
}

resource "aws_iam_role_policy" "auditor" {
  name   = "auditor"
  role   = aws_iam_role.auditor.id
  policy = data.aws_iam_policy_document.perms.json
}

resource "aws_lambda_function" "auditor" {
  function_name    = "iam-access-auditor"
  role             = aws_iam_role.auditor.arn
  runtime          = "python3.12"
  handler          = "auditor.handler.lambda_handler"
  filename         = data.archive_file.auditor.output_path
  source_code_hash = data.archive_file.auditor.output_base64sha256
  timeout          = 300
  memory_size      = 256

  environment {
    variables = {
      REPORT_BUCKET   = aws_s3_bucket.reports.bucket
      ALERT_TOPIC_ARN = aws_sns_topic.security.arn
      AUTO_REMEDIATE  = tostring(var.auto_remediate)
      ROLE_ALLOWLIST  = join(",", var.role_allowlist)
    }
  }

  depends_on = [aws_cloudwatch_log_group.auditor]
}

# ------------------------------------------------------------------ schedule
resource "aws_cloudwatch_event_rule" "daily" {
  name                = "iam-access-auditor-daily"
  schedule_expression = var.schedule
}

resource "aws_cloudwatch_event_target" "daily" {
  rule = aws_cloudwatch_event_rule.daily.name
  arn  = aws_lambda_function.auditor.arn
}

resource "aws_lambda_permission" "daily" {
  statement_id  = "AllowEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.auditor.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.daily.arn
}

output "report_bucket" {
  value = aws_s3_bucket.reports.bucket
}

output "alert_topic_arn" {
  value = aws_sns_topic.security.arn
}
```

</details>

<details>
<summary><code>terraform/variables.tf</code> (25 lines) &mdash; click to read the full file</summary>

```hcl
variable "region" {
  type    = string
  default = "us-east-1"
}

variable "alert_email" {
  type = string
}

variable "schedule" {
  type    = string
  default = "cron(0 6 * * ? *)"
}

variable "auto_remediate" {
  type        = bool
  default     = false
  description = "Deactivate (never delete) access keys older than the limit."
}

variable "role_allowlist" {
  type        = list(string)
  default     = []
  description = "Role names exempt from the unused-role rule (for example break-glass)."
}
```

</details>

<details>
<summary><code>terraform/versions.tf</code> (25 lines) &mdash; click to read the full file</summary>

```hcl
terraform {
  required_version = ">= 1.6.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.60"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.4"
    }
  }
}

provider "aws" {
  region = var.region

  default_tags {
    tags = {
      ManagedBy = "terraform"
      Stack     = "Access-Governance-Stale-Credential-Auditor"
    }
  }
}
```

</details>

## Verify it works

The tests are the executable specification of the behaviour. Run them all, then one file or one test while you work:

```bash
python -m pytest -v
python -m pytest tests/ -k <word-in-test-name> -v
```
| Test file | Test | What it proves |
|---|---|---|
| `tests/test_rules.py` | `test_old_key_is_high` | Old key is high. |
| `tests/test_rules.py` | `test_fresh_key_ok` | Fresh key ok. |
| `tests/test_rules.py` | `test_console_user_without_mfa` | Console user without mfa. |
| `tests/test_rules.py` | `test_console_user_with_mfa_ok` | Console user with mfa ok. |
| `tests/test_rules.py` | `test_root_findings` | Root findings. |
| `tests/test_rules.py` | `test_never_used_old_key_flagged_unused_too` | Never used old key flagged unused too. |
| `tests/test_rules.py` | `test_second_key_reported_separately` | Second key reported separately. |
| `tests/test_rules.py` | `test_unused_role_flagged` | Unused role flagged. |
| `tests/test_rules.py` | `test_recent_role_ok_and_new_never_used_role_ok` | Recent role ok and new never used role ok. |
| `tests/test_rules.py` | `test_never_used_old_role_flagged` | Never used old role flagged. |
| `tests/test_rules.py` | `test_service_linked_and_allowlisted_skipped` | Service linked and allowlisted skipped. |
| `tests/test_rules.py` | `test_sorting_summary_and_csv` | Sorting summary and csv. |

To see that a test genuinely protects behaviour, break the code on purpose (for example change a threshold constant), run the tests, watch the matching test fail with a clear message, then undo the change.

## How the CI pipeline protects you

`.github/workflows/ci.yml` runs automatically on every push and pull request on GitHub, so nobody can merge code that breaks the checks. Its steps, in order:


Open the **Actions** tab of your fork to watch it run. A red cross means a step failed; click it to read the log, fix the cause locally with the same command, and push again.

<details>
<summary><code>.github/workflows/ci.yml</code> (31 lines) &mdash; click to read the full file</summary>

```yaml
name: ci

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install -r tests/requirements.txt
      - run: pytest -q

  terraform:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: hashicorp/setup-terraform@v3
        with:
          terraform_version: 1.9.5
      - run: terraform -chdir=terraform fmt -check -recursive
      - run: terraform -chdir=terraform init -backend=false
      - run: terraform -chdir=terraform validate
```

</details>

## Make it your own

Follow this checklist to turn the project into your own, not a copy of mine:

1. **Fork or copy.** Click *Fork* on GitHub (or `git clone` then delete `.git` and run `git init`) so history starts clean.
2. **Rename identifiers.** Search for the project's resource and package names and replace them with yours: `git grep -n "<old-name>"`.
3. **Set your own values.** Put your region, domain names and sizing in `terraform.tfvars`; nothing account-specific is committed. Never commit state files or credentials.
4. **Change one resource at a time.** Edit a `.tf` file, run `terraform plan`, read the diff, apply, and commit. Small steps are easy to roll back.
5. **Keep the tests green.** They are your safety net when you change thresholds, schemas or rules.
6. **Update the diagram** in `docs/architecture.svg` and the notes in `docs/architecture.md` whenever the design changes, so the documentation stays true.
7. **Never commit secrets or account IDs.** Use environment variables or a secret manager; `.gitignore` already excludes common secret files.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `python` is not recognized | Python not on PATH | Reinstall and tick *Add python.exe to PATH*; or use `py` on Windows |
| `ModuleNotFoundError` when running tests | Virtual environment not active or dependencies not installed | Activate `.venv`, then re-run the install command |
| PowerShell: *running scripts is disabled* | Execution policy | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` |
| `pytest` collects 0 tests | Wrong directory | Run it from the repository root, where `conftest.py` lives |
| `Error: No valid credential sources found` | AWS credentials missing or expired | `aws sso login` or `aws configure`, then `aws sts get-caller-identity` |
| `AccessDenied` during apply | The IAM identity lacks permission | Attach the permissions the failing service needs; the message names the action |
| `BucketAlreadyExists` / name taken | S3 and some other names are global | Add a unique suffix variable to the name |
| `Error acquiring the state lock` | A previous run was interrupted | Confirm nobody else is running, then `terraform force-unlock <ID>` |
| Plan wants to destroy something unexpectedly | Resource renamed or moved | Use `terraform state mv` or a `moved` block instead of recreating |
| Provider download fails (`PROTOCOL_ERROR`, timeout) | Flaky network | Re-run `terraform init`; set `TF_PLUGIN_CACHE_DIR` to cache providers |

## Clean up

Destroy cloud resources as soon as you finish so they stop costing money:

```bash
terraform destroy
```
Review the list, type `yes`, and wait. Afterwards check the AWS console (or `terraform state list`, which should be empty). Some resources such as KMS keys are scheduled for deletion after a waiting period; that is normal.

Leave the Python environment with `deactivate` and delete the `.venv` folder when you no longer need it.

## Further reading

- [Terraform AWS provider docs](https://registry.terraform.io/providers/hashicorp/aws/latest/docs)
- [pytest documentation](https://docs.pytest.org/)
- [AWS documentation](https://docs.aws.amazon.com/)
- [GitHub Actions documentation](https://docs.github.com/actions)

- Architecture write-up for this repo: [architecture.md](architecture.md)


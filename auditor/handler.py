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

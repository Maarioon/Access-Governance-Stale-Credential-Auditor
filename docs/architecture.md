# Architecture

![Architecture](architecture.svg)

## Run sequence

1. EventBridge fires `cron(0 6 * * ? *)`.
2. The Lambda calls `iam:GenerateCredentialReport` until `COMPLETE`, then `iam:GetCredentialReport`.
3. It lists roles and reads `RoleLastUsed` (`iam:ListRoles` does not return it, so `iam:GetRole` is called per role; ~1 call/role, well inside limits for accounts under a few thousand roles).
4. `rules.evaluate()` turns that data into findings.
5. Findings are written to S3 (JSON + CSV). HIGH findings are published to SNS as one message per run.
6. If `AUTO_REMEDIATE=true`, keys flagged `ACCESS_KEY_OLD` are set `Inactive`.

## Least privilege for the auditor

Read: `iam:GenerateCredentialReport`, `iam:GetCredentialReport`, `iam:ListRoles`, `iam:GetRole`, `iam:ListAccessKeys`.
Write: `s3:PutObject` on the report prefix, `sns:Publish` on one topic.
Remediation: `iam:UpdateAccessKey` is attached **only** when `auto_remediate=true`.

## Not covered (by design)

- Policy content analysis (use IAM Access Analyzer policy validation in CI).
- Cross-account / organisation roll-up: deploy per account and aggregate reports, or run from the delegated admin account with `sts:AssumeRole` into a read-only audit role.

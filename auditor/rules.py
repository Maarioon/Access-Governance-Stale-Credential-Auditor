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

from datetime import datetime, timedelta, timezone

from auditor import rules

NOW = datetime(2026, 12, 18, tzinfo=timezone.utc)
HEADER = "user,password_enabled,mfa_active,access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date"


def report(*lines):
    return rules.parse_report("\n".join([HEADER, *lines]))


def iso(days_ago):
    return (NOW - timedelta(days=days_ago)).isoformat()


def names(findings):
    return sorted(f.rule for f in findings)


def test_old_key_is_high():
    rows = report(f"ci-deploy-bot,false,false,true,{iso(120)},{iso(1)},false,N/A,N/A")
    f = rules.evaluate_users(rows, NOW)
    assert names(f) == ["ACCESS_KEY_OLD"]
    assert f[0].severity == "HIGH" and f[0].resource == "ci-deploy-bot/access_key_1"


def test_fresh_key_ok():
    rows = report(f"svc,false,false,true,{iso(10)},{iso(1)},false,N/A,N/A")
    assert rules.evaluate_users(rows, NOW) == []


def test_console_user_without_mfa():
    rows = report("alice,true,false,false,N/A,N/A,false,N/A,N/A")
    assert names(rules.evaluate_users(rows, NOW)) == ["CONSOLE_USER_NO_MFA"]


def test_console_user_with_mfa_ok():
    assert rules.evaluate_users(report("alice,true,true,false,N/A,N/A,false,N/A,N/A"), NOW) == []


def test_root_findings():
    rows = report("<root_account>,not_supported,false,true,N/A,N/A,false,N/A,N/A")
    assert names(rules.evaluate_users(rows, NOW)) == ["ROOT_ACCESS_KEY", "ROOT_NO_MFA"]


def test_never_used_old_key_flagged_unused_too():
    rows = report(f"svc,false,false,true,{iso(200)},N/A,false,N/A,N/A")
    assert names(rules.evaluate_users(rows, NOW)) == ["ACCESS_KEY_OLD", "ACCESS_KEY_UNUSED"]


def test_second_key_reported_separately():
    rows = report(f"svc,false,false,true,{iso(5)},{iso(1)},true,{iso(400)},{iso(2)}")
    f = rules.evaluate_users(rows, NOW)
    assert [x.resource for x in f] == ["svc/access_key_2"]


def role(name, last_used_days=None, created_days=400, path="/"):
    return {
        "RoleName": name,
        "Arn": f"arn:aws:iam::1:role{path}{name}",
        "Path": path,
        "CreateDate": NOW - timedelta(days=created_days),
        "LastUsedDate": None if last_used_days is None else NOW - timedelta(days=last_used_days),
    }


def test_unused_role_flagged():
    assert names(rules.evaluate_roles([role("old", 90)], NOW)) == ["ROLE_UNUSED"]


def test_recent_role_ok_and_new_never_used_role_ok():
    assert rules.evaluate_roles([role("busy", 3), role("brand-new", None, created_days=5)], NOW) == []


def test_never_used_old_role_flagged():
    assert names(rules.evaluate_roles([role("ghost", None, created_days=200)], NOW)) == ["ROLE_UNUSED"]


def test_service_linked_and_allowlisted_skipped():
    roles = [role("AWSServiceRoleForX", 500, path="/aws-service-role/x/"), role("break-glass", 500)]
    assert rules.evaluate_roles(roles, NOW, allowlist=frozenset({"break-glass"})) == []


def test_sorting_summary_and_csv():
    f = rules.sort_findings([
        rules.Finding("ROLE_UNUSED", "MEDIUM", "r", "d"),
        rules.Finding("ROOT_NO_MFA", "HIGH", "root", "d"),
    ])
    assert f[0].severity == "HIGH"
    assert rules.summarize(f)["by_severity"] == {"HIGH": 1, "MEDIUM": 1}
    assert rules.to_csv(f).splitlines()[0] == "severity,rule,resource,detail"

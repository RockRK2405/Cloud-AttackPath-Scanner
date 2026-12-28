"""One positive and one negative test for every edge rule and finding category."""

from __future__ import annotations

from conftest import (
    ACCT,
    ADMIN,
    PUBLIC_URL_POLICY,
    allow,
    bucket,
    deny,
    doc,
    group,
    inline,
    inventory,
    lam,
    network,
    role,
    secret,
    trust_arn,
    trust_service,
    user,
)

from pathbreaker.core.graph import RULES, build_graph
from pathbreaker.core.model import AttachedPolicy, Confidence, InstanceProfile, Inventory, PublicAccessBlock

TESTED: set[str] = set()


def edges(inv: Inventory, rule: str) -> list[tuple[str, str, str]]:
    TESTED.add(rule)
    return [(e.src, e.dst, e.confidence.value) for e in build_graph(inv).edges if e.rule == rule]


def findings(inv: Inventory, cat: str) -> list[str]:
    return [f.resource for f in build_graph(inv).findings if f.category == cat]


ROLE_RO = role("web-role", inline("p", allow("s3:GetObject", "arn:aws:s3:::data/*")))


# NET-001 ---------------------------------------------------------------------------------
def test_net001_positive() -> None:
    assert edges(inventory(**network(), roles=[ROLE_RO]), "NET-001") == [("internet", "ec2:web", "confirmed")]


def test_net001_negative() -> None:
    assert edges(inventory(**network(route=False), roles=[ROLE_RO]), "NET-001") == []


# NET-002 ---------------------------------------------------------------------------------
def test_net002_positive() -> None:
    inv = inventory(
        roles=[role("fr", trust=trust_service("lambda.amazonaws.com"))],
        lambdas=[lam("fn", "fr", url="NONE", policy=PUBLIC_URL_POLICY)],
    )
    assert edges(inv, "NET-002") == [("internet", "lambda:fn", "confirmed")]


def test_net002_negative_iam_auth_and_missing_public_policy() -> None:
    inv = inventory(
        roles=[role("fr", trust=trust_service("lambda.amazonaws.com"))],
        lambdas=[lam("fn", "fr", url="AWS_IAM", policy=PUBLIC_URL_POLICY), lam("fn2", "fr", url="NONE")],
    )
    assert edges(inv, "NET-002") == []


# CMP-001 / CMP-002 -----------------------------------------------------------------------
def test_cmp001_positive_and_negative() -> None:
    assert edges(inventory(**network(), roles=[ROLE_RO]), "CMP-001") == [("ec2:web", "role:web-role", "confirmed")]
    assert edges(inventory(**network(profile=None), roles=[ROLE_RO]), "CMP-001") == []


def test_cmp002_positive_and_negative() -> None:
    r = role("fr", trust=trust_service("lambda.amazonaws.com"))
    assert edges(inventory(roles=[r], lambdas=[lam("fn", "fr")]), "CMP-002") == [("lambda:fn", "role:fr", "confirmed")]
    assert edges(inventory(roles=[r], lambdas=[lam("fn", "missing-role")]), "CMP-002") == []


# IAM-001 -----------------------------------------------------------------------------------
def test_iam001_positive() -> None:
    u = user("u", inline("p", allow("sts:AssumeRole", f"arn:aws:iam::{ACCT}:role/r")))
    r = role("r", trust=trust_arn(u.arn))
    assert edges(inventory(users=[u], roles=[r]), "IAM-001") == [("user:u", "role:r", "confirmed")]


def test_iam001_negative_identity_deny() -> None:
    u = user("u", inline("p", deny("sts:AssumeRole")))
    r = role("r", trust=trust_arn(u.arn))
    assert edges(inventory(users=[u], roles=[r]), "IAM-001") == []


def test_iam001_mfa_condition_is_possible() -> None:
    u = user("u", inline("p", allow("sts:AssumeRole")))
    r = role("r", trust=trust_arn(u.arn, Condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}}))
    assert edges(inventory(users=[u], roles=[r]), "IAM-001") == [("user:u", "role:r", "possible")]


# IAM-002 -----------------------------------------------------------------------------------
def _profile(role_name: str) -> InstanceProfile:
    return InstanceProfile(
        name=f"{role_name}-p", arn=f"arn:aws:iam::{ACCT}:instance-profile/{role_name}-p", role_names=[role_name]
    )


def test_iam002_positive() -> None:
    u = user("u", inline("p", allow(["iam:PassRole", "ec2:RunInstances"])))
    inv = inventory(users=[u], roles=[role("adm", ADMIN)], instance_profiles=[_profile("adm")])
    assert edges(inv, "IAM-002") == [("user:u", "role:adm", "confirmed")]


def test_iam002_negative_no_profile_and_cannot_create() -> None:
    u = user("u", inline("p", allow(["iam:PassRole", "ec2:RunInstances"])))
    assert edges(inventory(users=[u], roles=[role("adm", ADMIN)]), "IAM-002") == []


def test_iam002_negative_role_does_not_trust_ec2() -> None:
    u = user("u", inline("p", allow(["iam:PassRole", "ec2:RunInstances"])))
    inv = inventory(
        users=[u],
        roles=[role("adm", ADMIN, trust=trust_service("lambda.amazonaws.com"))],
        instance_profiles=[_profile("adm")],
    )
    assert edges(inv, "IAM-002") == []


# IAM-003 -----------------------------------------------------------------------------------
def test_iam003_positive() -> None:
    u = user("u", inline("p", allow(["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"])))
    inv = inventory(users=[u], roles=[role("adm", ADMIN, trust=trust_service("lambda.amazonaws.com"))])
    assert edges(inv, "IAM-003") == [("user:u", "role:adm", "confirmed")]


def test_iam003_without_invoke_is_possible_and_without_passrole_is_absent() -> None:
    r = role("adm", ADMIN, trust=trust_service("lambda.amazonaws.com"))
    u = user("u", inline("p", allow(["iam:PassRole", "lambda:CreateFunction"])))
    assert edges(inventory(users=[u], roles=[r]), "IAM-003") == [("user:u", "role:adm", "possible")]
    u2 = user("u", inline("p", allow(["lambda:CreateFunction", "lambda:InvokeFunction"])))
    assert edges(inventory(users=[u2], roles=[r]), "IAM-003") == []


# IAM-004 -----------------------------------------------------------------------------------
def test_iam004_positive_put_user_policy_on_self() -> None:
    u = user("u", inline("p", allow("iam:PutUserPolicy", f"arn:aws:iam::{ACCT}:user/u")))
    assert edges(inventory(users=[u]), "IAM-004") == [("user:u", "admin", "confirmed")]


def test_iam004_positive_create_policy_version_of_own_policy() -> None:
    parn = f"arn:aws:iam::{ACCT}:policy/mine"
    u = user(
        "u", AttachedPolicy(name="mine", arn=parn, kind="managed", document=doc(allow("iam:CreatePolicyVersion", parn)))
    )
    assert edges(inventory(users=[u]), "IAM-004") == [("user:u", "admin", "confirmed")]


def test_iam004_negative_other_user_only_and_boundary() -> None:
    u = user("u", inline("p", allow("iam:PutUserPolicy", f"arn:aws:iam::{ACCT}:user/someone-else")))
    assert edges(inventory(users=[u]), "IAM-004") == []
    b = inline("boundary", allow("s3:GetObject"))
    u2 = user("u2", inline("p", allow("iam:PutUserPolicy", f"arn:aws:iam::{ACCT}:user/u2")), boundary=b)
    assert edges(inventory(users=[u2]), "IAM-004") == []


def test_iam004_set_default_version_is_possible() -> None:
    parn = f"arn:aws:iam::{ACCT}:policy/mine"
    u = user(
        "u", AttachedPolicy(name="mine", arn=parn, kind="managed", document=doc(allow("iam:SetDefaultPolicyVersion")))
    )
    assert edges(inventory(users=[u]), "IAM-004") == [("user:u", "admin", "possible")]


def test_iam004_group_policy_edit() -> None:
    g = group("g", inline("p", allow("iam:AttachGroupPolicy")))
    u = user("u", groups=["g"])
    assert edges(inventory(users=[u], groups=[g]), "IAM-004") == [("user:u", "admin", "confirmed")]


# IAM-005 -----------------------------------------------------------------------------------
def test_iam005_positive_and_negative() -> None:
    a = user("a", inline("p", allow("iam:CreateAccessKey", f"arn:aws:iam::{ACCT}:user/b")))
    b = user("b")
    assert edges(inventory(users=[a, b]), "IAM-005") == [("user:a", "user:b", "confirmed")]
    a2 = user("a", inline("p", allow("iam:CreateAccessKey", f"arn:aws:iam::{ACCT}:user/a")))
    assert edges(inventory(users=[a2, b]), "IAM-005") == []


# IAM-006 -----------------------------------------------------------------------------------
def test_iam006_positive_and_negative() -> None:
    u = user("u", inline("p", allow("iam:UpdateAssumeRolePolicy")))
    assert edges(inventory(users=[u], roles=[role("r")]), "IAM-006") == [("user:u", "role:r", "confirmed")]
    u2 = user("u", inline("p", allow("iam:UpdateAssumeRolePolicy"), deny("sts:AssumeRole")))
    assert edges(inventory(users=[u2], roles=[role("r")]), "IAM-006") == []


# IAM-007 -----------------------------------------------------------------------------------
def test_iam007_positive_and_negative() -> None:
    assert edges(inventory(roles=[role("r", ADMIN)]), "IAM-007") == [("role:r", "admin", "confirmed")]
    assert edges(inventory(roles=[role("r", inline("p", allow("s3:*")))]), "IAM-007") == []


# IAM-008 -----------------------------------------------------------------------------------
def test_iam008_positive_modify_role_you_can_assume() -> None:
    u = user("u", inline("p", allow(["sts:AssumeRole", "iam:AttachRolePolicy"], f"arn:aws:iam::{ACCT}:role/r")))
    r = role("r", trust=trust_arn(u.arn))
    assert edges(inventory(users=[u], roles=[r]), "IAM-008") == [("user:u", "admin", "confirmed")]


def test_iam008_negative_cannot_become_the_role() -> None:
    u = user("u", inline("p", allow("iam:AttachRolePolicy", f"arn:aws:iam::{ACCT}:role/r")))
    r = role("r")  # trusts ec2 only
    assert edges(inventory(users=[u], roles=[r]), "IAM-008") == []


# IAM-009 -----------------------------------------------------------------------------------
def test_iam009_positive_and_negative() -> None:
    u = user("u", inline("p", allow("iam:AddUserToGroup")))
    assert edges(inventory(users=[u], groups=[group("admins", ADMIN)]), "IAM-009") == [("user:u", "admin", "confirmed")]
    assert edges(inventory(users=[u], groups=[group("readers", inline("p", allow("s3:Get*")))]), "IAM-009") == []


# IAM-010 -----------------------------------------------------------------------------------
def test_iam010_positive_and_negative() -> None:
    r = role("fr", trust=trust_service("lambda.amazonaws.com"))
    u = user("u", inline("p", allow(["lambda:UpdateFunctionCode", "lambda:InvokeFunction"])))
    assert edges(inventory(users=[u], roles=[r], lambdas=[lam("fn", "fr")]), "IAM-010") == [
        ("user:u", "lambda:fn", "confirmed")
    ]
    u2 = user("u", inline("p", allow("lambda:GetFunction")))
    assert edges(inventory(users=[u2], roles=[r], lambdas=[lam("fn", "fr")]), "IAM-010") == []


# DATA-001 / DATA-002 -------------------------------------------------------------------------
def test_data001_positive_and_negative() -> None:
    assert edges(inventory(roles=[ROLE_RO], buckets=[bucket("data")]), "DATA-001") == [
        ("role:web-role", "s3:data", "confirmed")
    ]
    assert edges(inventory(roles=[ROLE_RO], buckets=[bucket("other")]), "DATA-001") == []


def test_data001_prefix_grant_is_possible() -> None:
    r = role("r", inline("p", allow("s3:GetObject", "arn:aws:s3:::data/reports/*")))
    assert edges(inventory(roles=[r], buckets=[bucket("data")]), "DATA-001") == [("role:r", "s3:data", "possible")]


def test_data001_bucket_policy_deny() -> None:
    bp = doc({"Effect": "Deny", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::data/*"})
    assert edges(inventory(roles=[ROLE_RO], buckets=[bucket("data", policy=bp)]), "DATA-001") == []


def test_data002_positive_and_negative() -> None:
    w = role("w", inline("p", allow("s3:PutObject", "arn:aws:s3:::data/*")))
    assert edges(inventory(roles=[w], buckets=[bucket("data")]), "DATA-002") == [("role:w", "s3:data", "confirmed")]
    assert edges(inventory(roles=[ROLE_RO], buckets=[bucket("data")]), "DATA-002") == []


# DATA-003 ------------------------------------------------------------------------------------
PUBLIC_BP = doc({"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::pub/*"})


def test_data003_positive() -> None:
    inv = inventory(buckets=[bucket("pub", policy=PUBLIC_BP)])
    assert edges(inv, "DATA-003") == [("internet", "s3:pub", "confirmed")]


def test_data003_negative_block_public_access() -> None:
    inv = inventory(buckets=[bucket("pub", policy=PUBLIC_BP, pab=PublicAccessBlock(restrict_public_buckets=True))])
    assert edges(inv, "DATA-003") == []
    acct = inventory(
        buckets=[bucket("pub", policy=PUBLIC_BP)],
        account_public_access_block=PublicAccessBlock(block_public_policy=True),
    )
    assert edges(acct, "DATA-003") == []


def test_data003_unknown_account_block_is_possible() -> None:
    inv = inventory(buckets=[bucket("pub", policy=PUBLIC_BP)], account_public_access_block_known=False)
    assert edges(inv, "DATA-003") == [("internet", "s3:pub", "possible")]


# DATA-004 -----------------------------------------------------------------------------------
def test_data004_positive_and_negative() -> None:
    r = role("r", inline("p", allow("secretsmanager:GetSecretValue")))
    assert edges(inventory(roles=[r], secrets=[secret("db")]), "DATA-004") == [("role:r", "secret:db", "confirmed")]
    r2 = role("r", inline("p", allow("secretsmanager:DescribeSecret")))
    assert edges(inventory(roles=[r2], secrets=[secret("db")]), "DATA-004") == []


def test_data004_customer_kms_key_is_possible() -> None:
    r = role("r", inline("p", allow("secretsmanager:GetSecretValue")))
    s = secret("db", kms_key_id="arn:aws:kms:us-east-1:123456789012:key/abc")
    assert edges(inventory(roles=[r], secrets=[s]), "DATA-004") == [("role:r", "secret:db", "possible")]


# DATA-005 -----------------------------------------------------------------------------------
def test_data005_positive_and_negative() -> None:
    assert edges(inventory(buckets=[bucket("b", "restricted")]), "DATA-005") == [("s3:b", "data:s3:b", "confirmed")]
    assert edges(inventory(buckets=[bucket("b", "internal")]), "DATA-005") == []


def test_secrets_default_to_confidential() -> None:
    assert edges(inventory(secrets=[secret("s")]), "DATA-005") == [("secret:s", "data:secret:s", "confirmed")]


# DATA-006 -----------------------------------------------------------------------------------
def test_data006_positive_and_negative() -> None:
    sp = doc({"Effect": "Allow", "Principal": "*", "Action": "secretsmanager:GetSecretValue", "Resource": "*"})
    assert edges(inventory(secrets=[secret("s", policy=sp)]), "DATA-006") == [("internet", "secret:s", "possible")]
    assert edges(inventory(secrets=[secret("s")]), "DATA-006") == []


# findings ------------------------------------------------------------------------------------
def test_findings_positive_and_negative() -> None:
    inv = inventory(
        **network(),
        roles=[ROLE_RO, role("adm", ADMIN)],
        buckets=[bucket("pub", policy=PUBLIC_BP)],
        users=[user("dev", inline("p", allow("iam:PutUserPolicy", f"arn:aws:iam::{ACCT}:user/dev")))],
        lambdas=[lam("fn", "web-role", url="NONE", policy=PUBLIC_URL_POLICY)],
    )
    assert findings(inv, "SG_OPEN_TO_INTERNET") == ["sg:web-sg"]
    assert findings(inv, "INSTANCE_PUBLIC_IP") == ["ec2:web"]
    assert findings(inv, "S3_PUBLIC_READ") == ["s3:pub"]
    assert findings(inv, "IAM_ADMIN_EQUIVALENT") == ["role:adm"]
    assert findings(inv, "IAM_PRIVESC_PERMISSION") == ["user:dev"]
    assert findings(inv, "LAMBDA_PUBLIC") == ["lambda:fn"]
    quiet = inventory(**network(public_ip=False, sg_cidr="10.0.0.0/8"), roles=[ROLE_RO], buckets=[bucket("b")])
    for cat in (
        "SG_OPEN_TO_INTERNET",
        "INSTANCE_PUBLIC_IP",
        "S3_PUBLIC_READ",
        "IAM_ADMIN_EQUIVALENT",
        "IAM_PRIVESC_PERMISSION",
        "LAMBDA_PUBLIC",
    ):
        assert findings(quiet, cat) == []


def test_every_edge_carries_evidence_rule_and_confidence() -> None:
    u = user("u", inline("p", allow("sts:AssumeRole")))
    inv = inventory(
        **network(), users=[u], roles=[ROLE_RO, role("r", trust=trust_arn(u.arn))], buckets=[bucket("data")]
    )
    for e in build_graph(inv).edges:
        assert e.rule in RULES and e.evidence and e.confidence in (Confidence.CONFIRMED, Confidence.POSSIBLE)


def test_zz_every_rule_has_tests() -> None:
    # Runs last (alphabetical within module): every rule id must have been exercised above.
    assert set(RULES) <= TESTED, sorted(set(RULES) - TESTED)


def test_secret_deny_fix_matches_any_real_suffix() -> None:
    from pathbreaker.core.graph import secret_arn_pattern
    from pathbreaker.core.policy import wildcard_match

    pat = secret_arn_pattern(f"arn:aws:secretsmanager:us-east-1:{ACCT}:secret:db-PbPlan")
    assert pat.endswith(":secret:db-??????")
    assert wildcard_match(pat, f"arn:aws:secretsmanager:us-east-1:{ACCT}:secret:db-Xy12Ab")
    assert not wildcard_match(pat, f"arn:aws:secretsmanager:us-east-1:{ACCT}:secret:db-prod-Xy12Ab")

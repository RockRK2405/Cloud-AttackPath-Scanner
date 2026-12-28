"""IAM evaluation edge cases."""

from __future__ import annotations

from conftest import ACCT, ADMIN, allow, deny, doc, inline, inventory, role, trust_arn, user

from pathbreaker.core.iam import IamEngine, admin_equivalent
from pathbreaker.core.model import AttachedPolicy, Tri
from pathbreaker.core.policy import parse_policy, wildcard_match


def engine_for(*principals: object) -> IamEngine:
    users = [p for p in principals if p.__class__.__name__ == "IamUser"]
    roles = [p for p in principals if p.__class__.__name__ == "IamRole"]
    return IamEngine(inventory(users=users, roles=roles))


def ident(u: object, action: str, resource: str) -> Tri:
    eng = engine_for(u)
    return eng.identity(eng.views()[0], action, resource).result


# ---- Tri logic --------------------------------------------------------------------------


def test_tri_truth_tables() -> None:
    Y, N, M = Tri.YES, Tri.NO, Tri.MAYBE
    assert (Y & M) is M and (N & M) is N and (Y & Y) is Y
    assert (N | M) is M and (Y | M) is Y and (N | N) is N
    assert ~Y is N and ~N is Y and ~M is M


# ---- parsing and wildcards ------------------------------------------------------------------


def test_single_statement_and_string_actions_are_normalised() -> None:
    d = parse_policy('{"Statement": {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}}')
    assert d.statements[0].actions == ["s3:GetObject"]


def test_url_encoded_policy_from_iam_is_decoded() -> None:
    d = parse_policy(
        "%7B%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22%2C%22Action%22%3A%22*%22%2C%22Resource%22%3A%22*%22%7D%5D%7D"
    )
    assert d.statements[0].actions == ["*"]


def test_wildcards() -> None:
    assert wildcard_match("arn:aws:s3:::b/*", "arn:aws:s3:::b/x/y")
    assert wildcard_match("s3:Get*", "s3:getobject", case_insensitive=True)
    assert wildcard_match("arn:aws:iam::1:role/r?", "arn:aws:iam::1:role/r1")
    assert not wildcard_match("arn:aws:iam::1:role/r?", "arn:aws:iam::1:role/r12")
    assert not wildcard_match("arn:aws:s3:::B/*", "arn:aws:s3:::b/x")  # resources are case-sensitive


# ---- identity policies ------------------------------------------------------------------


def test_allow_and_implicit_deny() -> None:
    u = user("u", inline("p", allow("s3:GetObject", "arn:aws:s3:::b/*")))
    assert ident(u, "s3:GetObject", "arn:aws:s3:::b/k") is Tri.YES
    assert ident(u, "s3:PutObject", "arn:aws:s3:::b/k") is Tri.NO
    assert ident(u, "s3:GetObject", "arn:aws:s3:::other/k") is Tri.NO


def test_explicit_deny_wins_over_allow() -> None:
    u = user(
        "u", inline("p", allow("iam:PassRole")), inline("d", deny("iam:PassRole", f"arn:aws:iam::{ACCT}:role/admin"))
    )
    assert ident(u, "iam:PassRole", f"arn:aws:iam::{ACCT}:role/admin") is Tri.NO
    assert ident(u, "iam:PassRole", f"arn:aws:iam::{ACCT}:role/other") is Tri.YES


def test_not_action_and_not_resource() -> None:
    u = user(
        "u",
        inline(
            "p",
            {"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"},
            {"Effect": "Allow", "Action": "s3:*", "NotResource": "arn:aws:s3:::secret/*"},
        ),
    )
    assert ident(u, "iam:CreateUser", "*") is Tri.NO
    assert ident(u, "ec2:RunInstances", "*") is Tri.YES
    assert ident(u, "s3:GetObject", "arn:aws:s3:::secret/x") is Tri.YES  # via the NotAction statement
    u2 = user("u2", inline("p", {"Effect": "Allow", "Action": "s3:*", "NotResource": "arn:aws:s3:::secret/*"}))
    assert ident(u2, "s3:GetObject", "arn:aws:s3:::secret/x") is Tri.NO
    assert ident(u2, "s3:GetObject", "arn:aws:s3:::public/x") is Tri.YES


def test_not_action_deny() -> None:
    u = user("u", inline("p", allow("*"), {"Effect": "Deny", "NotAction": "s3:GetObject", "Resource": "*"}))
    assert ident(u, "s3:GetObject", "arn:aws:s3:::b/k") is Tri.YES
    assert ident(u, "iam:PutUserPolicy", "*") is Tri.NO


def test_unknown_policy_document_is_maybe_not_safe() -> None:
    u = user("u", AttachedPolicy(name="mystery", arn=f"arn:aws:iam::{ACCT}:policy/mystery", kind="managed"))
    assert ident(u, "s3:GetObject", "arn:aws:s3:::b/k") is Tri.MAYBE


def test_unknown_policy_alongside_explicit_deny_is_still_deny() -> None:
    u = user("u", AttachedPolicy(name="mystery", kind="inline"), inline("d", deny("*")))
    assert ident(u, "s3:GetObject", "x") is Tri.NO


def test_aws_managed_policy_is_resolved_from_bundled_copy() -> None:
    assert ident(user("u", ADMIN), "iam:CreateUser", "*") is Tri.YES


def test_group_policies_apply_to_members() -> None:
    from conftest import group

    g = group("devs", inline("p", allow("s3:GetObject")))
    u = user("u", groups=["devs"])
    eng = IamEngine(inventory(users=[u], groups=[g]))
    assert eng.identity(eng.views()[0], "s3:GetObject", "arn:aws:s3:::b/k").result is Tri.YES


def test_policy_variable_username() -> None:
    u = user("alice", inline("p", allow("iam:PutUserPolicy", f"arn:aws:iam::{ACCT}:user/${{aws:username}}")))
    assert ident(u, "iam:PutUserPolicy", f"arn:aws:iam::{ACCT}:user/alice") is Tri.YES
    assert ident(u, "iam:PutUserPolicy", f"arn:aws:iam::{ACCT}:user/bob") is Tri.NO


def test_unresolvable_policy_variable_is_maybe() -> None:
    u = user("alice", inline("p", allow("s3:GetObject", "arn:aws:s3:::b/${aws:PrincipalTag/team}/*")))
    assert ident(u, "s3:GetObject", "arn:aws:s3:::b/x/y") is Tri.MAYBE


# ---- permissions boundaries --------------------------------------------------------------


def test_boundary_limits_identity_permissions() -> None:
    b = inline("boundary", allow(["s3:GetObject", "s3:ListBucket"]))
    u = user("u", inline("p", allow("*")), boundary=b)
    assert ident(u, "iam:PutUserPolicy", "*") is Tri.NO
    assert ident(u, "s3:GetObject", "arn:aws:s3:::b/k") is Tri.YES


def test_unknown_boundary_is_maybe() -> None:
    u = user("u", inline("p", allow("*")))
    u.boundary_unknown = True
    assert ident(u, "iam:PutUserPolicy", "*") is Tri.MAYBE


# ---- conditions ------------------------------------------------------------------------------


def test_mfa_condition_is_unresolvable() -> None:
    u = user("u", inline("p", allow("s3:GetObject", Condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}})))
    assert ident(u, "s3:GetObject", "x") is Tri.MAYBE


def test_secure_transport_is_attacker_controlled() -> None:
    u = user(
        "u",
        inline(
            "p",
            allow("s3:GetObject", Condition={"Bool": {"aws:SecureTransport": "true"}}),
            deny("s3:GetObject", Condition={"Bool": {"aws:SecureTransport": "false"}}),
        ),
    )
    assert ident(u, "s3:GetObject", "x") is Tri.YES


def test_deny_with_unresolvable_condition_makes_allow_possible() -> None:
    u = user(
        "u",
        inline(
            "p", allow("s3:GetObject"), deny("s3:GetObject", Condition={"IpAddress": {"aws:SourceIp": "1.2.3.4/32"}})
        ),
    )
    assert ident(u, "s3:GetObject", "x") is Tri.MAYBE


def test_principal_account_condition() -> None:
    u = user("u", inline("p", allow("s3:GetObject", Condition={"StringEquals": {"aws:PrincipalAccount": ACCT}})))
    assert ident(u, "s3:GetObject", "x") is Tri.YES
    u2 = user(
        "u", inline("p", allow("s3:GetObject", Condition={"StringEquals": {"aws:PrincipalAccount": "999999999999"}}))
    )
    assert ident(u2, "s3:GetObject", "x") is Tri.NO


def test_negated_operator_and_if_exists_with_missing_key() -> None:
    eng = engine_for(user("x"))
    pol = doc(
        {
            "Effect": "Allow",
            "Principal": "*",
            "Action": "s3:GetObject",
            "Resource": "*",
            "Condition": {"StringNotEquals": {"aws:PrincipalAccount": "999999999999"}},
        }
    )
    # anonymous caller: key missing → negated operator is true → public
    assert eng.anonymous_access("s3:GetObject", "arn:aws:s3:::b/k", pol, "bp").result is Tri.YES
    pol2 = doc(
        {
            "Effect": "Allow",
            "Principal": "*",
            "Action": "s3:GetObject",
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:PrincipalAccount": ACCT}},
        }
    )
    assert eng.anonymous_access("s3:GetObject", "arn:aws:s3:::b/k", pol2, "bp").result is Tri.NO
    pol3 = doc(
        {
            "Effect": "Allow",
            "Principal": "*",
            "Action": "s3:GetObject",
            "Resource": "*",
            "Condition": {"StringEqualsIfExists": {"aws:PrincipalAccount": ACCT}},
        }
    )
    assert eng.anonymous_access("s3:GetObject", "arn:aws:s3:::b/k", pol3, "bp").result is Tri.YES


def test_multivalued_condition_is_maybe() -> None:
    u = user("u", inline("p", allow("s3:GetObject", Condition={"ForAnyValue:StringEquals": {"aws:TagKeys": "x"}})))
    assert ident(u, "s3:GetObject", "x") is Tri.MAYBE


# ---- resource policies and trust ----------------------------------------------------------


def test_bucket_policy_direct_grant_needs_no_identity_policy_for_users() -> None:
    u = user("u")
    eng = engine_for(u)
    bp = doc({"Effect": "Allow", "Principal": {"AWS": u.arn}, "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"})
    assert eng.access(eng.views()[0], "s3:GetObject", "arn:aws:s3:::b/k", bp).result is Tri.YES


def test_bucket_policy_account_grant_needs_identity_policy() -> None:
    u = user("u")
    eng = engine_for(u)
    bp = doc(
        {
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ACCT}:root"},
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::b/*",
        }
    )
    assert eng.access(eng.views()[0], "s3:GetObject", "arn:aws:s3:::b/k", bp).result is Tri.NO


def test_bucket_policy_explicit_deny_beats_identity_allow() -> None:
    u = user("u", inline("p", allow("s3:*")))
    eng = engine_for(u)
    bp = doc({"Effect": "Deny", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"})
    assert eng.access(eng.views()[0], "s3:GetObject", "arn:aws:s3:::b/k", bp).result is Tri.NO


def test_direct_resource_grant_to_role_is_limited_by_boundary_but_not_for_user() -> None:
    b = inline("boundary", allow("ec2:Describe*"))
    r = role("r", boundary=b)
    u = user("u", boundary=b)
    eng = engine_for(r, u)
    rv = next(v for v in eng.views() if v.kind == "role")
    uv = next(v for v in eng.views() if v.kind == "user")
    for pv, expected in ((rv, Tri.NO), (uv, Tri.YES)):
        bp = doc(
            {"Effect": "Allow", "Principal": {"AWS": pv.arn}, "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}
        )
        assert eng.access(pv, "s3:GetObject", "arn:aws:s3:::b/k", bp).result is expected


def test_trust_policy_is_mandatory_for_assume_role() -> None:
    u = user("u", inline("p", allow("sts:AssumeRole")))
    r = role("r")  # trusts ec2 only
    eng = engine_for(u, r)
    uv = eng.views()[0]
    assert eng.access(uv, "sts:AssumeRole", r.arn, r.trust_policy, resource_policy_required=True).result is Tri.NO


def test_trust_naming_user_directly_needs_no_identity_policy() -> None:
    u = user("u")
    r = role("r", trust=trust_arn(f"arn:aws:iam::{ACCT}:user/u"))
    eng = engine_for(u, r)
    uv = eng.views()[0]
    assert eng.access(uv, "sts:AssumeRole", r.arn, r.trust_policy, resource_policy_required=True).result is Tri.YES


def test_trust_of_account_root_needs_identity_policy() -> None:
    r = role("r", trust=trust_arn(f"arn:aws:iam::{ACCT}:root"))
    for u, expected in ((user("u"), Tri.NO), (user("u", inline("p", allow("sts:AssumeRole"))), Tri.YES)):
        eng = engine_for(u, r)
        uv = eng.views()[0]
        assert eng.access(uv, "sts:AssumeRole", r.arn, r.trust_policy, resource_policy_required=True).result is expected


def test_unknown_trust_policy_only_possible_for_referenced_or_permitted_principals() -> None:
    r = role("r")
    r.trust_policy = None
    r.trust_policy_refs = [f"arn:aws:iam::{ACCT}:user/ref"]
    eng = engine_for(user("ref"), user("other"), r)
    ref, other = eng.views()[0], eng.views()[1]
    req = {
        "resource_policy_unknown": True,
        "resource_policy_required": True,
        "possible_direct_grantees": frozenset(r.trust_policy_refs),
    }
    assert eng.access(ref, "sts:AssumeRole", r.arn, None, **req).result is Tri.MAYBE  # type: ignore[arg-type]
    assert eng.access(other, "sts:AssumeRole", r.arn, None, **req).result is Tri.NO  # type: ignore[arg-type]


# ---- admin equivalence -------------------------------------------------------------------


def test_admin_equivalent_positive_and_negative() -> None:
    eng = engine_for(user("a", inline("p", allow("*"))), user("b", inline("p", allow(["iam:*", "s3:*"]))))
    a, b = eng.views()
    assert admin_equivalent(eng, a)[0] is Tri.YES
    assert admin_equivalent(eng, b)[0] is Tri.NO

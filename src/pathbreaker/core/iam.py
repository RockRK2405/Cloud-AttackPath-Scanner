"""Static IAM policy evaluation with three-valued results.

Implements the parts of the documented AWS evaluation logic that matter for a single account:

* explicit ``Deny`` in any applicable policy wins;
* identity-based policies (inline, managed, through groups) must allow, unless a resource-based
  policy grants access directly to the principal's ARN (same-account rule);
* a permissions boundary limits identity-based permissions (and resource-based grants to a role,
  but not grants made directly to an IAM user ARN);
* ``NotAction``, ``NotResource``, ``NotPrincipal``, ``*``/``?`` wildcards, ``${aws:username}``;
* a small set of condition keys whose value is known statically (principal account/ARN,
  username, Lambda URL auth type) or controlled by the attacker (``aws:SecureTransport``).

Anything else (other condition keys, unknown policy documents, unresolved variables) gives
``Tri.MAYBE``, which becomes a *possible* edge. Not supported: SCPs, RCPs, session policies,
cross-account evaluation, KMS key policies. These are listed in the README limitations.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from functools import cache
from importlib import resources
from typing import Literal

from pathbreaker.core.model import (
    AttachedPolicy,
    IamRole,
    IamUser,
    Inventory,
    PolicyDocument,
    Statement,
    Tri,
)
from pathbreaker.core.policy import action_matches, describe_statement, parse_policy, wildcard_match

PrincipalKind = Literal["user", "role", "anonymous", "service"]


@dataclass(frozen=True)
class RequestContext:
    """Who is asking. ``principal_arn is None`` means an anonymous internet caller."""

    kind: PrincipalKind
    principal_arn: str | None = None
    account: str | None = None
    username: str | None = None
    service: str | None = None
    extra: tuple[tuple[str, str], ...] = ()

    def known_keys(self) -> dict[str, str | None]:
        keys: dict[str, str | None] = {
            "aws:principalaccount": self.account,
            "aws:principalarn": self.principal_arn,
            "aws:username": self.username if self.kind == "user" else None,
            "aws:principaltype": {"user": "User", "role": "AssumedRole", "anonymous": "Anonymous", "service": None}[
                self.kind
            ],
        }
        for k, v in self.extra:
            keys[k.lower()] = v
        return keys


ANONYMOUS = RequestContext(kind="anonymous")

# Keys whose value the attacker chooses: an Allow conditioned on them can be satisfied and a
# Deny conditioned on them can be avoided.
ATTACKER_CONTROLLED = {"aws:securetransport", "aws:useragent", "aws:referer", "aws:requestedregion"}

_STRING_OPS = {
    "StringEquals": ("eq", False, False),
    "StringNotEquals": ("eq", True, False),
    "StringEqualsIgnoreCase": ("eq", False, True),
    "StringNotEqualsIgnoreCase": ("eq", True, True),
    "StringLike": ("like", False, False),
    "StringNotLike": ("like", True, False),
    "ArnEquals": ("like", False, False),
    "ArnLike": ("like", False, False),
    "ArnNotEquals": ("like", True, False),
    "ArnNotLike": ("like", True, False),
    "Bool": ("eq", False, True),
}


def _eval_one(op: str, key: str, values: list[str], ctx: RequestContext, effect: str) -> tuple[Tri, str]:
    base, if_exists = (op[: -len("IfExists")], True) if op.endswith("IfExists") else (op, False)
    k = key.lower()
    if ":" in base and base.split(":", 1)[0] in ("ForAnyValue", "ForAllValues"):
        return Tri.MAYBE, f"multi-valued condition {op} on {key} is not evaluated"
    if k in ATTACKER_CONTROLLED:
        return (Tri.YES if effect == "Allow" else Tri.NO), f"{key} is chosen by the caller"
    known = ctx.known_keys()
    if base == "Null":
        if k not in known:
            return Tri.MAYBE, f"cannot tell whether {key} is present"
        present = known[k] is not None
        want_null = values[0].lower() == "true"
        return Tri.of(present != want_null), f"Null check on {key}"
    if base not in _STRING_OPS or k not in known:
        return Tri.MAYBE, f"condition {op} on {key} cannot be resolved statically"
    mode, negated, ignore_case = _STRING_OPS[base]
    actual = known[k]
    if actual is None:
        # AWS: a missing key makes a positive operator false and a negated operator true,
        # unless ...IfExists is used, which makes the test true.
        if if_exists:
            return Tri.YES, f"{key} absent, {op} passes"
        return Tri.of(negated), f"{key} absent for this caller"
    if mode == "eq":
        hit = any((actual.lower() == v.lower()) if ignore_case else actual == v for v in values)
    else:
        hit = any(wildcard_match(v, actual, case_insensitive=ignore_case) for v in values)
    return Tri.of(hit != negated), f"{key}={actual} {'satisfies' if hit != negated else 'fails'} {op}"


def eval_conditions(st: Statement, ctx: RequestContext) -> tuple[Tri, list[str]]:
    result = Tri.YES
    notes: list[str] = []
    for op, kv in st.conditions.items():
        for key, values in kv.items():
            r, note = _eval_one(op, key, values, ctx, st.effect)
            result = result & r
            notes.append(note)
    return result, notes


def _substitute(pattern: str, ctx: RequestContext) -> str | None:
    if "${" not in pattern:
        return pattern
    out = pattern
    for key, val in ctx.known_keys().items():
        token = "${" + key + "}"
        if token in out.lower():
            if val is None:
                return None
            idx = out.lower().index(token)
            out = out[:idx] + val + out[idx + len(token) :]
    for literal, rep in (("${*}", "*"), ("${?}", "?"), ("${$}", "$")):
        out = out.replace(literal, rep)
    return None if "${" in out else out


def _resource_match(st: Statement, resource: str, ctx: RequestContext) -> Tri:
    if st.resources is None and st.not_resources is None:
        return Tri.YES  # trust policies have no Resource element
    patterns = st.resources if st.resources is not None else st.not_resources or []
    hit = Tri.NO
    for p in patterns:
        sub = _substitute(p, ctx)
        if sub is None:
            hit = hit | Tri.MAYBE
        elif wildcard_match(sub, resource):
            hit = Tri.YES
            break
    return hit if st.resources is not None else ~hit


def _action_match(st: Statement, action: str) -> bool:
    if st.actions is not None:
        return any(action_matches(p, action) for p in st.actions)
    return not any(action_matches(p, action) for p in (st.not_actions or []))


PrincipalHit = Literal["public", "account", "direct", "service", "none"]


def principal_match(st: Statement, ctx: RequestContext, resource_account: str) -> tuple[Tri, PrincipalHit]:
    """Does the Principal element of a resource-based policy statement cover the caller?"""

    def covers(block: dict[str, list[str]]) -> tuple[Tri, PrincipalHit]:
        best: tuple[Tri, PrincipalHit] = (Tri.NO, "none")
        for key, values in block.items():
            for v in values:
                if key == "*" or v == "*":
                    return Tri.YES, "public"
                if key == "AWS":
                    acct = v if v.isdigit() else None
                    if v.startswith("arn:aws:iam::") and v.endswith(":root"):
                        acct = v.split(":")[4]
                    if acct is not None:
                        if ctx.account == acct:
                            best = (Tri.YES, "account")
                        continue
                    if ctx.principal_arn and v == ctx.principal_arn:
                        return Tri.YES, "direct"
                if key == "Service" and ctx.service and v == ctx.service:
                    return Tri.YES, "service"
        return best

    if st.principals is not None:
        return covers(st.principals)
    if st.not_principals is not None:
        t, _ = covers(st.not_principals)
        return ~t, "public"
    return Tri.NO, "none"


def match_statement(st: Statement, action: str, resource: str, ctx: RequestContext) -> tuple[Tri, list[str]]:
    if not _action_match(st, action):
        return Tri.NO, []
    r = _resource_match(st, resource, ctx)
    if r is Tri.NO:
        return Tri.NO, []
    c, notes = eval_conditions(st, ctx)
    return r & c, notes


# --------------------------------------------------------------------------------------------


@dataclass
class Decision:
    result: Tri
    allow: Tri = Tri.NO
    deny: Tri = Tri.NO
    boundary: Tri = Tri.YES
    evidence: list[str] = field(default_factory=list)

    def __bool__(self) -> bool:  # pragma: no cover - guard against misuse
        raise TypeError("use .result, a Decision is three-valued")


@cache
def aws_managed_policies() -> dict[str, PolicyDocument]:
    raw = json.loads(resources.files("pathbreaker.core").joinpath("data/aws_managed_policies.json").read_text())
    return {v["arn"]: parse_policy(v["document"]) for v in raw["policies"].values()}


@dataclass
class PrincipalView:
    kind: Literal["user", "role"]
    name: str
    arn: str
    policies: list[tuple[str, PolicyDocument | None]]  # (label, doc)
    boundary: tuple[str, PolicyDocument | None] | None
    boundary_unknown: bool
    node_id: str

    @property
    def ctx(self) -> RequestContext:
        return RequestContext(
            kind=self.kind,
            principal_arn=self.arn,
            account=self.arn.split(":")[4],
            username=self.name if self.kind == "user" else None,
        )


def _evaluate_docs(
    docs: list[tuple[str, PolicyDocument | None]], action: str, resource: str, ctx: RequestContext
) -> tuple[Tri, Tri, list[str]]:
    """Return (allow, deny, evidence) over a set of policies."""
    allow, deny = Tri.NO, Tri.NO
    evidence: list[str] = []
    for label, doc in docs:
        if doc is None:
            allow, deny = allow | Tri.MAYBE, deny | Tri.MAYBE
            evidence.append(f"{label}: content unknown, so {action} may be allowed or denied")
            continue
        for st in doc.statements:
            m, notes = match_statement(st, action, resource, ctx)
            if m is Tri.NO:
                continue
            where = describe_statement(label, st)
            suffix = f" [{'; '.join(notes)}]" if notes else ""
            if st.effect == "Deny":
                deny = deny | m
                evidence.append(f"{where} {'denies' if m is Tri.YES else 'may deny'} {action} on {resource}{suffix}")
            else:
                allow = allow | m
                evidence.append(f"{where} {'allows' if m is Tri.YES else 'may allow'} {action} on {resource}{suffix}")
    return allow, deny, evidence


class IamEngine:
    def __init__(self, inv: Inventory) -> None:
        self.inv = inv
        self._managed = {p.arn: p.document for p in inv.managed_policies}
        self._aws = aws_managed_policies()
        self._views: dict[str, PrincipalView] = {}

    # ---- principal views ----------------------------------------------------------------
    def _doc(self, p: AttachedPolicy) -> PolicyDocument | None:
        if p.document is not None:
            return p.document
        if p.arn:
            if p.arn in self._managed and self._managed[p.arn] is not None:
                return self._managed[p.arn]
            return self._aws.get(p.arn)
        return None

    def _label(self, p: AttachedPolicy) -> str:
        base = f"inline policy {p.name}" if p.kind in ("inline", "group_inline") else f"managed policy {p.name}"
        return f"{base} (via group {p.via_group})" if p.via_group else base

    def user_view(self, u: IamUser) -> PrincipalView:
        key = f"user:{u.name}"
        if key not in self._views:
            docs = [(self._label(p), self._doc(p)) for p in u.policies]
            for gname in u.group_names:
                g = self.inv.group(gname)
                if g is None:
                    docs.append((f"group {gname}", None))
                    continue
                for p in g.policies:
                    gp = p.model_copy(update={"via_group": gname})
                    docs.append((self._label(gp), self._doc(gp)))
            boundary = (self._label(u.boundary), self._doc(u.boundary)) if u.boundary else None
            self._views[key] = PrincipalView("user", u.name, u.arn, docs, boundary, u.boundary_unknown, key)
        return self._views[key]

    def role_view(self, r: IamRole) -> PrincipalView:
        key = f"role:{r.name}"
        if key not in self._views:
            docs = [(self._label(p), self._doc(p)) for p in r.policies]
            boundary = (self._label(r.boundary), self._doc(r.boundary)) if r.boundary else None
            self._views[key] = PrincipalView("role", r.name, r.arn, docs, boundary, r.boundary_unknown, key)
        return self._views[key]

    def views(self) -> list[PrincipalView]:
        return [self.user_view(u) for u in self.inv.users] + [self.role_view(r) for r in self.inv.roles]

    # ---- evaluation ---------------------------------------------------------------------
    def identity(self, pv: PrincipalView, action: str, resource: str) -> Decision:
        ctx = pv.ctx
        allow, deny, ev = _evaluate_docs(pv.policies, action, resource, ctx)
        boundary = Tri.YES
        if pv.boundary_unknown:
            boundary = Tri.MAYBE
            ev.append("permissions boundary content unknown")
        elif pv.boundary is not None:
            b_allow, b_deny, b_ev = _evaluate_docs([pv.boundary], action, resource, ctx)
            boundary = b_allow & ~b_deny
            ev += [f"boundary: {e}" for e in b_ev] or [f"boundary {pv.boundary[0]} does not allow {action}"]
        result = ~deny & allow & boundary
        return Decision(result=result, allow=allow, deny=deny, boundary=boundary, evidence=ev)

    def access(
        self,
        pv: PrincipalView,
        action: str,
        resource: str,
        resource_policy: PolicyDocument | None = None,
        resource_policy_unknown: bool = False,
        resource_label: str = "resource policy",
        possible_direct_grantees: frozenset[str] = frozenset(),
        resource_policy_required: bool = False,
    ) -> Decision:
        """Same-account access decision combining identity and resource-based policies.

        ``resource_policy_required`` is True for role trust policies: the trust policy must admit
        the caller (directly, or by trusting the account so that the identity policy decides).
        For S3 and Secrets Manager an identity-policy allow alone is enough in the same account.
        """
        d = self.identity(pv, action, resource)
        if resource_policy is None and not resource_policy_unknown:
            if resource_policy_required:
                return Decision(
                    result=Tri.NO,
                    allow=d.allow,
                    deny=d.deny,
                    boundary=d.boundary,
                    evidence=d.evidence + [f"{resource_label} is missing"],
                )
            return d
        ctx = pv.ctx
        account = self.inv.account_id
        r_deny, r_direct, r_account = Tri.NO, Tri.NO, Tri.NO
        ev = list(d.evidence)
        if resource_policy_unknown:
            r_deny = Tri.MAYBE
            if resource_policy_required:
                r_account = Tri.MAYBE
            if pv.arn in possible_direct_grantees or pv.name in possible_direct_grantees:
                r_direct = Tri.MAYBE
            ev.append(f"{resource_label}: content unknown before apply")
        if resource_policy is not None:
            for st in resource_policy.statements:
                m, notes = match_statement(st, action, resource, ctx)
                if m is Tri.NO:
                    continue
                p, hit = principal_match(st, ctx, account)
                m = m & p
                if m is Tri.NO:
                    continue
                where = describe_statement(resource_label, st)
                suffix = f" [{'; '.join(notes)}]" if notes else ""
                if st.effect == "Deny":
                    r_deny = r_deny | m
                    ev.append(f"{where} denies {action}{suffix}")
                elif hit in ("direct", "public", "service"):
                    r_direct = r_direct | m
                    ev.append(f"{where} grants {action} directly to the caller{suffix}")
                else:
                    r_account = r_account | m
        # A direct grant to a role is still limited by the role's boundary; to a user it is not.
        direct = r_direct if pv.kind == "user" else (r_direct & d.boundary)
        allowed = d.allow & d.boundary
        if resource_policy_required:
            allowed = allowed & r_account
        result = ~(d.deny | r_deny) & (allowed | direct)
        return Decision(result=result, allow=d.allow | r_direct, deny=d.deny | r_deny, boundary=d.boundary, evidence=ev)

    def anonymous_access(
        self,
        action: str,
        resource: str,
        resource_policy: PolicyDocument | None,
        label: str,
        extra: tuple[tuple[str, str], ...] = (),
    ) -> Decision:
        """Can an anonymous internet caller perform ``action``, according to a resource policy?"""
        if resource_policy is None:
            return Decision(result=Tri.NO)
        ctx = RequestContext(kind="anonymous", extra=extra)
        allow, deny = Tri.NO, Tri.NO
        ev: list[str] = []
        for st in resource_policy.statements:
            m, notes = match_statement(st, action, resource, ctx)
            if m is Tri.NO:
                continue
            p, hit = principal_match(st, ctx, self.inv.account_id)
            if hit != "public":
                continue
            m = m & p
            if m is Tri.NO:
                continue
            where = describe_statement(label, st)
            suffix = f" [{'; '.join(notes)}]" if notes else ""
            if st.effect == "Deny":
                deny = deny | m
                ev.append(f"{where} denies anonymous {action}{suffix}")
            else:
                allow = allow | m
                ev.append(f'{where} allows anyone (Principal "*") to {action}{suffix}')
        return Decision(result=~deny & allow, allow=allow, deny=deny, evidence=ev)

    def trust_allows(
        self, role: IamRole, ctx: RequestContext, action: str = "sts:AssumeRole"
    ) -> tuple[Tri, PrincipalHit, list[str]]:
        """Does the role's trust policy admit the caller? Returns (result, how, evidence)."""
        if role.trust_policy is None:
            return Tri.MAYBE, "none", [f"trust policy of role {role.name} unknown before apply"]
        allow, deny = Tri.NO, Tri.NO
        how: PrincipalHit = "none"
        ev: list[str] = []
        for st in role.trust_policy.statements:
            if not _action_match(st, action):
                continue
            p, hit = principal_match(st, ctx, self.inv.account_id)
            c, notes = eval_conditions(st, ctx)
            m = p & c
            if m is Tri.NO:
                continue
            suffix = f" [{'; '.join(notes)}]" if notes else ""
            where = describe_statement(f"trust policy of role {role.name}", st)
            if st.effect == "Deny":
                deny = deny | m
                ev.append(f"{where} denies {action}{suffix}")
            else:
                if how == "none" or hit == "direct":
                    how = hit
                allow = allow | m
                ev.append(f"{where} trusts {_describe_hit(hit, ctx)}{suffix}")
        return ~deny & allow, how, ev


def _describe_hit(hit: PrincipalHit, ctx: RequestContext) -> str:
    return {
        "public": 'everyone (Principal "*")',
        "account": f"the whole account {ctx.account} (identity policy must also allow)",
        "direct": ctx.principal_arn or "the caller",
        "service": f"the service {ctx.service}",
        "none": "nobody",
    }[hit]


ADMIN_PROBES = [
    ("iam:PutRolePolicy", "arn:aws:iam::{acct}:role/pathbreaker-probe"),
    ("iam:AttachUserPolicy", "arn:aws:iam::{acct}:user/pathbreaker-probe"),
    ("iam:CreateAccessKey", "arn:aws:iam::{acct}:user/pathbreaker-probe"),
    ("iam:PassRole", "arn:aws:iam::{acct}:role/pathbreaker-probe"),
    ("sts:AssumeRole", "arn:aws:iam::{acct}:role/pathbreaker-probe"),
    ("s3:GetObject", "arn:aws:s3:::pathbreaker-probe/object"),
    ("secretsmanager:GetSecretValue", "arn:aws:secretsmanager:{region}:{acct}:secret:pathbreaker-probe-AbCdEf"),
    ("ec2:RunInstances", "arn:aws:ec2:{region}:{acct}:instance/*"),
    ("lambda:UpdateFunctionCode", "arn:aws:lambda:{region}:{acct}:function:pathbreaker-probe"),
]


def admin_equivalent(engine: IamEngine, pv: PrincipalView) -> tuple[Tri, list[str]]:
    """A principal is admin-equivalent if it is allowed every probe action (DECISIONS D-006)."""
    result = Tri.YES
    ev: list[str] = []
    for action, res in ADMIN_PROBES:
        d = engine.identity(pv, action, res.format(acct=engine.inv.account_id, region=engine.inv.region))
        result = result & d.result
        if result is Tri.NO:
            return Tri.NO, []
        if d.result is Tri.MAYBE:
            ev.append(f"{action}: undecided")
    if result is Tri.YES:
        allowed = sorted(
            {e.split(" allows ")[0] for e in engine.identity(pv, "iam:PutRolePolicy", "*").evidence if " allows " in e}
        )
        ev = [f"allowed every admin probe action ({', '.join(a for a, _ in ADMIN_PROBES)})"]
        if allowed:
            ev.append("granted by " + ", ".join(allowed))
    return result, ev

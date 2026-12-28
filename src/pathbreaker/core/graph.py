"""Build the attack graph from an :class:`Inventory`.

Every traversable edge records the rule that created it, a confidence level, human-readable
evidence and the fix keys that would (each on its own) remove it. Rules are listed in
:data:`RULES`; each one has a positive and a negative test in ``tests/``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

import networkx as nx

from pathbreaker.core.iam import (
    ANONYMOUS,
    IamEngine,
    PrincipalView,
    RequestContext,
    admin_equivalent,
)
from pathbreaker.core.model import (
    SENSITIVE,
    Bucket,
    Confidence,
    IamRole,
    IamUser,
    Inventory,
    LambdaFunction,
    Tri,
)
from pathbreaker.core.network import instance_exposure, is_public_cidr

RULES: dict[str, str] = {
    "NET-001": "Internet can reach the instance (public IP + IGW route + security group + network ACL)",
    "NET-002": "Internet can invoke the Lambda function (function URL with NONE auth / public policy)",
    "CMP-001": "Instance runs with the role of its instance profile",
    "CMP-002": "Lambda function runs with its execution role",
    "IAM-001": "Principal can assume the role (identity policy and trust policy agree)",
    "IAM-002": "iam:PassRole + ec2:RunInstances: launch an instance with a more privileged role",
    "IAM-003": "iam:PassRole + lambda:CreateFunction: run code as a more privileged role",
    "IAM-004": "Principal can rewrite its own permissions (policy-edit escalation)",
    "IAM-005": "Principal can create credentials for another user (access key / console password)",
    "IAM-006": "Principal can rewrite a role's trust policy and then assume it",
    "IAM-007": "Principal already holds admin-equivalent permissions",
    "IAM-008": "Principal can rewrite the permissions of another principal it can already become",
    "IAM-009": "User can add itself to a group that gives it admin",
    "IAM-010": "Principal can replace a Lambda function's code and so act as its role",
    "DATA-001": "Principal can read objects in the bucket",
    "DATA-002": "Principal can write objects in the bucket",
    "DATA-003": "Anyone on the internet can read objects in the bucket",
    "DATA-004": "Principal can read the secret value",
    "DATA-005": "Bucket/secret holds sensitive data (DataClassification tag)",
    "DATA-006": "Secret resource policy allows any AWS principal",
}

ESCALATION_RULES = {"IAM-002", "IAM-003", "IAM-004", "IAM-005", "IAM-006", "IAM-008", "IAM-009", "IAM-010"}

FINDING_CATEGORIES = {
    "SG_OPEN_TO_INTERNET": "Security group allows inbound traffic from 0.0.0.0/0 or ::/0",
    "INSTANCE_PUBLIC_IP": "Instance has a public IPv4 address",
    "S3_PUBLIC_READ": "Bucket objects are readable by anyone",
    "IAM_ADMIN_EQUIVALENT": "Principal has admin-equivalent permissions",
    "IAM_PRIVESC_PERMISSION": "Principal has an effective privilege-escalation permission",
    "LAMBDA_PUBLIC": "Lambda function can be invoked by anyone",
}


@dataclass
class Edge:
    src: str
    dst: str
    kind: str
    rule: str
    confidence: Confidence
    evidence: list[str]
    fix_keys: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "src": self.src,
            "dst": self.dst,
            "kind": self.kind,
            "rule": self.rule,
            "rule_title": RULES.get(self.rule, ""),
            "confidence": self.confidence.value,
            "evidence": self.evidence,
            "fix_keys": self.fix_keys,
        }


@dataclass
class Finding:
    category: str
    resource: str
    confidence: Confidence
    evidence: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "title": FINDING_CATEGORIES[self.category],
            "resource": self.resource,
            "confidence": self.confidence.value,
            "evidence": self.evidence,
        }


@dataclass
class FixCandidate:
    key: str
    title: str
    node: str
    template: str | None
    params: dict[str, Any]
    guidance: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "title": self.title,
            "node": self.node,
            "template": self.template,
            "params": self.params,
            "guidance": self.guidance,
        }


@dataclass
class AttackGraph:
    graph: nx.MultiDiGraph
    edges: list[Edge]
    findings: list[Finding]
    fixes: dict[str, FixCandidate]
    entry_points: list[str]
    targets: list[str]
    gaps: list[dict[str, Any]]


def _node_user(u: IamUser | PrincipalView) -> str:
    return f"user:{u.name}"


def secret_arn_pattern(arn: str) -> str:
    """Secret ARNs end in ``-`` plus 6 random characters chosen by AWS; a fix must match the real
    ARN, not the one predicted from a plan, so use AWS's documented ``-??????`` pattern."""
    return re.sub(r"-[A-Za-z0-9]{6}$", "-??????", arn)


class _Builder:
    def __init__(self, inv: Inventory) -> None:
        self.inv = inv
        self.engine = IamEngine(inv)
        self.g = nx.MultiDiGraph()
        self.edges: list[Edge] = []
        self.findings: list[Finding] = []
        self.fixes: dict[str, FixCandidate] = {}
        self.acct = inv.account_id
        self.region = inv.region
        self._lambda_public: dict[str, Tri] = {}

    # ---- helpers --------------------------------------------------------------------------
    def node(self, nid: str, kind: str, label: str, **attrs: Any) -> None:
        if nid not in self.g:
            self.g.add_node(nid, kind=kind, label=label, **attrs)

    def edge(
        self, src: str, dst: str, kind: str, rule: str, t: Tri, evidence: list[str], fix_keys: list[str] | None = None
    ) -> None:
        if t is Tri.NO:
            return
        e = Edge(src, dst, kind, rule, Confidence.from_tri(t), evidence, fix_keys or [])
        self.edges.append(e)
        self.g.add_edge(src, dst, key=f"{rule}:{len(self.edges)}", edge=e)

    def finding(self, category: str, resource: str, t: Tri, evidence: list[str]) -> None:
        if t is not Tri.NO:
            self.findings.append(Finding(category, resource, Confidence.from_tri(t), evidence))

    def fix(
        self,
        key: str,
        title: str,
        node: str,
        template: str | None = None,
        params: dict[str, Any] | None = None,
        guidance: str = "",
    ) -> str:
        if key not in self.fixes:
            self.fixes[key] = FixCandidate(key, title, node, template, params or {}, guidance)
        return key

    def deny_fix(self, pv: PrincipalView, actions: list[str], resource: str, why: str) -> str:
        key = f"deny|{pv.node_id}|{','.join(actions)}|{resource}"
        return self.fix(
            key,
            f"Explicitly deny {', '.join(actions)} on {resource} for {pv.kind} {pv.name}",
            pv.node_id,
            template="iam_explicit_deny",
            params={
                "principal_kind": pv.kind,
                "principal_name": pv.name,
                "principal_tf": self.principal_tf(pv),
                "actions": actions,
                "resource": resource,
            },
            guidance=f"{why} Prefer removing the permission from the granting policy; the explicit "
            "deny is a safe, additive stop-gap that is easy to verify.",
        )

    def principal_tf(self, pv: PrincipalView) -> str | None:
        obj: IamUser | IamRole | None = self.inv.user(pv.name) if pv.kind == "user" else self.inv.role(pv.name)
        return obj.tf_address if obj else None

    # ---- build ----------------------------------------------------------------------------
    def run(self) -> AttackGraph:
        inv = self.inv
        self.node("internet", "internet", "Internet")
        self.node("admin", "admin", f"Account admin ({inv.account_id})")
        views = self.engine.views()
        self.view_by_node = {v.node_id: v for v in views}
        for v in views:
            src = inv.user(v.name) if v.kind == "user" else inv.role(v.name)
            self.node(v.node_id, v.kind, v.name, arn=v.arn, tf_address=src.tf_address if src else None)
        self.admin = {v.node_id: admin_equivalent(self.engine, v) for v in views}
        self._data_nodes()
        self._network()
        self._lambdas()
        modify: list[tuple[PrincipalView, PrincipalView, Tri, list[str], list[str]]] = []
        for pv in views:
            self._principal(pv, views, modify)
        self._modify_others(modify)
        self._public_data()
        self._findings(views)
        entries = ["internet"] + [
            v.node_id for v in views if v.kind == "user" and self.admin[v.node_id][0] is not Tri.YES
        ]
        targets = ["admin"] + [n for n, d in self.g.nodes(data=True) if d.get("kind") == "data"]
        return AttackGraph(
            self.g, self.edges, self.findings, self.fixes, entries, targets, [gap.model_dump() for gap in inv.gaps]
        )

    def _data_nodes(self) -> None:
        for b in self.inv.buckets:
            nid = f"s3:{b.name}"
            self.node(nid, "s3", b.name, sensitivity=b.sensitivity.value, arn=b.arn, tf_address=b.tf_address)
            if b.sensitivity in SENSITIVE:
                d = f"data:{nid}"
                self.node(d, "data", f"{b.sensitivity.value} data in {b.name}", sensitivity=b.sensitivity.value)
                self.edge(
                    nid,
                    d,
                    "stores",
                    "DATA-005",
                    Tri.YES,
                    [f"bucket {b.name} is tagged DataClassification={b.sensitivity.value}"],
                )
        for s in self.inv.secrets:
            nid = f"secret:{s.name}"
            self.node(nid, "secret", s.name, sensitivity=s.sensitivity.value, arn=s.arn, tf_address=s.tf_address)
            if s.sensitivity in SENSITIVE:
                d = f"data:{nid}"
                self.node(d, "data", f"{s.sensitivity.value} secret value of {s.name}", sensitivity=s.sensitivity.value)
                self.edge(
                    nid,
                    d,
                    "stores",
                    "DATA-005",
                    Tri.YES,
                    [f"secret {s.name} is {s.sensitivity.value} (tag or default for secrets)"],
                )

    # ---- network ---------------------------------------------------------------------------
    def _network(self) -> None:
        inv = self.inv
        for sg in inv.security_groups:
            self.node(f"sg:{sg.name}", "sg", sg.name, resource_id=sg.id, tf_address=sg.tf_address)
        for sn in inv.subnets:
            self.node(f"subnet:{sn.name or sn.id}", "subnet", sn.name or sn.id, resource_id=sn.id)
        for inst in inv.instances:
            if inst.state in ("terminated", "shutting-down"):
                continue
            nid = f"ec2:{inst.name}"
            self.node(nid, "ec2", inst.name, resource_id=inst.id, tf_address=inst.tf_address)
            for gid in inst.security_group_ids:
                grp_sg = inv.security_group(gid)
                if grp_sg:
                    self.g.add_edge(nid, f"sg:{grp_sg.name}", key="context", edge=None, kind="context")
            inst_sn = inv.subnet(inst.subnet_id)
            if inst_sn:
                self.g.add_edge(nid, f"subnet:{inst_sn.name or inst_sn.id}", key="context", edge=None, kind="context")
            exp = instance_exposure(inv, inst)
            if exp.result is not Tri.NO:
                keys = []
                for k in exp.fix_keys:
                    keys.append(self._network_fix(k, inst.tf_address))
                ev = exp.evidence + ([f"open ports: {', '.join(exp.ports)}"] if exp.ports else [])
                self.edge("internet", nid, "can_reach", "NET-001", exp.result, ev, keys)
            self._runs_as_instance(inst.name, inst.instance_profile, inst.instance_profile_unknown, nid)

    def _network_fix(self, key: str, tf: str | None) -> str:
        parts = key.split("|")
        if parts[0] == "ec2-public-ip":
            return self.fix(
                key,
                f"Remove the public IP from {parts[1]}",
                parts[1],
                template="ec2_no_public_ip",
                params={"instance_tf": tf},
                guidance="Serve the instance through a load balancer, VPN or SSM Session Manager instead.",
            )
        if parts[0] == "route-igw":
            return self.fix(
                key,
                f"Remove the 0.0.0.0/0 -> internet gateway route from route table {parts[1]}",
                f"rt:{parts[1]}",
                guidance="Move the instance to a private subnet; this affects every "
                "instance in subnets that use the route table.",
            )
        return self.fix(
            key,
            f"Restrict {parts[1]} ingress {parts[3]} from {parts[2]}",
            parts[1],
            guidance="Replace the world-open rule with the specific source ranges that need access.",
        )

    def _runs_as_instance(self, name: str, profile_name: str | None, unknown: bool, nid: str) -> None:
        if unknown:
            self.inv.gaps.append(_gap("ec2", name, "instance profile unknown before apply"))
            return
        if not profile_name:
            return
        prof = self.inv.instance_profile(profile_name)
        if prof is None:
            self.inv.gaps.append(_gap("iam", profile_name, "instance profile not found in inventory"))
            return
        for rn in prof.role_names:
            if self.inv.role(rn):
                self.edge(
                    nid,
                    f"role:{rn}",
                    "runs_as",
                    "CMP-001",
                    Tri.YES,
                    [
                        f"instance {name} uses instance profile {prof.name} with role {rn}",
                        "code running on the instance can obtain the role's credentials (IMDS)",
                    ],
                    [
                        self.fix(
                            f"detach-profile|{nid}",
                            f"Detach instance profile {prof.name} from {name}",
                            nid,
                            guidance="Give the instance a role scoped to what it really needs.",
                        )
                    ],
                )

    # ---- lambda -----------------------------------------------------------------------------
    def lambda_public(self, fn: LambdaFunction) -> tuple[Tri, list[str], list[str]]:
        ev: list[str] = []
        fixes: list[str] = []
        url = Tri.NO
        if fn.url_unknown:
            url = Tri.MAYBE
            ev.append("function URL configuration unknown")
        elif fn.url_auth_type is not None:
            if fn.url_auth_type.upper() == "NONE":
                url = Tri.YES
                ev.append(f"function URL of {fn.name} uses authorization type NONE")
                fixes.append(
                    self.fix(
                        f"lambda-url-auth|lambda:{fn.name}",
                        f"Require AWS_IAM auth on the function URL of {fn.name}",
                        f"lambda:{fn.name}",
                        template="lambda_url_iam_auth",
                        params={"url_tf": fn.url_tf_address},
                        guidance="Callers then need signed requests; "
                        "put CloudFront + OAC in front if it must be public.",
                    )
                )
            else:
                ev.append(f"function URL of {fn.name} requires {fn.url_auth_type}")
        extra = (("lambda:FunctionUrlAuthType", (fn.url_auth_type or "").upper()),)
        if fn.policy_unknown:
            pol = Tri.MAYBE
            ev.append("function resource policy unknown")
        else:
            d = self.engine.anonymous_access(
                "lambda:InvokeFunctionUrl", fn.arn, fn.policy, f"resource policy of {fn.name}", extra
            )
            pol = d.result
            ev += d.evidence
        via_url = url & pol
        direct = Tri.NO
        if not fn.policy_unknown and fn.policy is not None:
            dd = self.engine.anonymous_access(
                "lambda:InvokeFunction", fn.arn, fn.policy, f"resource policy of {fn.name}", extra
            )
            # Principal "*" on the Invoke API means any AWS account, not anonymous HTTP.
            direct = dd.result & Tri.MAYBE
            ev += dd.evidence
        result = via_url | direct
        if result is not Tri.NO:
            fixes.append(
                self.fix(
                    f"lambda-public-permission|lambda:{fn.name}",
                    f"Remove the public statement from the resource policy of {fn.name}",
                    f"lambda:{fn.name}",
                    guidance='Delete the aws_lambda_permission with principal "*".',
                )
            )
        elif url is Tri.YES:
            ev.append("but no resource policy statement lets anyone invoke the URL, so it is not public")
        return result, ev, fixes

    def _lambdas(self) -> None:
        for fn in self.inv.lambdas:
            nid = f"lambda:{fn.name}"
            self.node(nid, "lambda", fn.name, arn=fn.arn, tf_address=fn.tf_address)
            pub, ev, fixes = self.lambda_public(fn)
            self.edge("internet", nid, "can_reach", "NET-002", pub, ev, fixes)
            self._lambda_public[fn.name] = pub
            if fn.role_unknown:
                self.inv.gaps.append(_gap("lambda", fn.name, "execution role unknown before apply"))
                continue
            role = self.inv.role_by_arn(fn.role_arn) if fn.role_arn else None
            if role is None and fn.role_arn:
                role = self.inv.role(fn.role_arn.rsplit("/", 1)[-1])
            if role:
                self.edge(
                    nid,
                    f"role:{role.name}",
                    "runs_as",
                    "CMP-002",
                    Tri.YES,
                    [f"function {fn.name} executes with role {role.name}"],
                    [
                        self.fix(
                            f"lambda-role|{nid}",
                            f"Scope down the execution role of {fn.name}",
                            nid,
                            guidance="Grant only the specific secrets/buckets the function uses.",
                        )
                    ],
                )

    # ---- IAM ---------------------------------------------------------------------------------
    def _principal(
        self,
        pv: PrincipalView,
        views: list[PrincipalView],
        modify: list[tuple[PrincipalView, PrincipalView, Tri, list[str], list[str]]],
    ) -> None:
        inv, eng = self.inv, self.engine
        adm, adm_ev = self.admin[pv.node_id]
        if adm is not Tri.NO:
            self.edge(
                pv.node_id,
                "admin",
                "can_escalate_to",
                "IAM-007",
                adm,
                adm_ev,
                [
                    self.fix(
                        f"admin-policy|{pv.node_id}",
                        f"Remove admin-equivalent permissions from {pv.name}",
                        pv.node_id,
                        guidance='Replace AdministratorAccess / "*" with a least-privilege policy.',
                    )
                ],
            )
        if adm is Tri.YES:
            return  # admin subsumes every other capability; keeps the graph readable (D-008)

        # IAM-001 assume role
        for role in inv.roles:
            if role.name == pv.name and pv.kind == "role":
                continue
            d = eng.access(
                pv,
                "sts:AssumeRole",
                role.arn,
                role.trust_policy,
                role.trust_policy is None,
                f"trust policy of role {role.name}",
                frozenset(role.trust_policy_refs),
                resource_policy_required=True,
            )
            if d.result is Tri.NO:
                continue
            _, _, tev = eng.trust_allows(role, pv.ctx)
            self.edge(
                pv.node_id,
                f"role:{role.name}",
                "can_assume",
                "IAM-001",
                d.result,
                tev + d.evidence,
                [
                    self.deny_fix(pv, ["sts:AssumeRole"], role.arn, "Stops this principal assuming the role."),
                    self.fix(
                        f"trust|role:{role.name}|{pv.node_id}",
                        f"Remove {pv.name} from the trust policy of {role.name}",
                        f"role:{role.name}",
                        guidance="Edit assume_role_policy so it no longer names this principal.",
                    ),
                ],
            )

        # IAM-002 / IAM-003 PassRole to compute
        ec2_ctx = RequestContext(kind="service", service="ec2.amazonaws.com")
        lam_ctx = RequestContext(kind="service", service="lambda.amazonaws.com")
        inst_arn = f"arn:aws:ec2:{self.region}:{self.acct}:instance/*"
        fn_arn = f"arn:aws:lambda:{self.region}:{self.acct}:function:*"
        for role in inv.roles:
            if role.name == pv.name and pv.kind == "role":
                continue
            passd = eng.identity(pv, "iam:PassRole", role.arn)
            if passd.result is Tri.NO:
                continue
            fixkey = self.deny_fix(pv, ["iam:PassRole"], role.arn, "Stops passing this role to new compute.")
            t_ec2, _, _ = eng.trust_allows(role, ec2_ctx)
            if t_ec2 is not Tri.NO:
                run = eng.identity(pv, "ec2:RunInstances", inst_arn)
                has_profile = any(role.name in p.role_names for p in inv.instance_profiles)
                prof = (
                    Tri.YES
                    if has_profile
                    else (
                        eng.identity(
                            pv, "iam:CreateInstanceProfile", f"arn:aws:iam::{self.acct}:instance-profile/*"
                        ).result
                        & eng.identity(
                            pv, "iam:AddRoleToInstanceProfile", f"arn:aws:iam::{self.acct}:instance-profile/*"
                        ).result
                    )
                )
                t = passd.result & run.result & t_ec2 & prof
                self.edge(
                    pv.node_id,
                    f"role:{role.name}",
                    "can_escalate_to",
                    "IAM-002",
                    t,
                    passd.evidence
                    + run.evidence
                    + [
                        f"role {role.name} trusts ec2.amazonaws.com",
                        "an instance profile for the role already exists"
                        if has_profile
                        else "principal can create an instance profile for the role",
                    ],
                    [fixkey],
                )
            t_lam, _, _ = eng.trust_allows(role, lam_ctx)
            if t_lam is not Tri.NO:
                create = eng.identity(pv, "lambda:CreateFunction", fn_arn)
                invoke = eng.identity(pv, "lambda:InvokeFunction", fn_arn).result | (
                    eng.identity(pv, "lambda:CreateFunctionUrlConfig", fn_arn).result
                    & eng.identity(pv, "lambda:AddPermission", fn_arn).result
                )
                trig = invoke if invoke is not Tri.NO else Tri.MAYBE  # an event source might trigger it
                t = passd.result & create.result & t_lam & trig
                self.edge(
                    pv.node_id,
                    f"role:{role.name}",
                    "can_escalate_to",
                    "IAM-003",
                    t,
                    passd.evidence
                    + create.evidence
                    + [
                        f"role {role.name} trusts lambda.amazonaws.com",
                        "principal can invoke the new function"
                        if invoke is Tri.YES
                        else "invocation is not directly allowed; a trigger might run it",
                    ],
                    [fixkey],
                )

        # IAM-005 credential takeover
        for user in inv.users:
            if pv.kind == "user" and user.name == pv.name:
                continue
            acts = ["iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile"]
            t, ev, used = Tri.NO, [], []
            for a in acts:
                d = eng.identity(pv, a, user.arn)
                if d.result is not Tri.NO:
                    t = t | d.result
                    ev += d.evidence
                    used.append(a)
            self.edge(
                pv.node_id,
                f"user:{user.name}",
                "can_escalate_to",
                "IAM-005",
                t,
                ev + [f"new credentials for {user.name} carry all of {user.name}'s permissions"],
                [self.deny_fix(pv, used, user.arn, "Stops creating credentials for this user.")] if used else [],
            )

        # IAM-006 trust rewrite
        for role in inv.roles:
            if role.name == pv.name and pv.kind == "role":
                continue
            upd = eng.identity(pv, "iam:UpdateAssumeRolePolicy", role.arn)
            if upd.result is Tri.NO:
                continue
            blocked = eng.identity(pv, "sts:AssumeRole", role.arn).deny
            t = upd.result & ~blocked
            self.edge(
                pv.node_id,
                f"role:{role.name}",
                "can_escalate_to",
                "IAM-006",
                t,
                upd.evidence + [f"after naming itself in the trust policy of {role.name} it can assume the role"],
                [self.deny_fix(pv, ["iam:UpdateAssumeRolePolicy"], role.arn, "Stops rewriting the trust policy.")],
            )

        # IAM-004 / IAM-008 permission modification
        for other in views:
            mt, mev, mused = self._can_modify(pv, other)
            if mt is Tri.NO:
                continue
            if other.node_id == pv.node_id:
                keys = [
                    self.deny_fix(pv, sorted({a for a, _ in mused}), res, "Stops self-escalation.")
                    for res in sorted({res for _, res in mused})
                ]
                self.edge(
                    pv.node_id,
                    "admin",
                    "can_escalate_to",
                    "IAM-004",
                    mt,
                    mev + ["it can grant itself AdministratorAccess"],
                    keys,
                )
            else:
                modify.append((pv, other, mt, mev, [f"{a}|{res}" for a, res in mused]))

        # IAM-009 join a group
        if pv.kind == "user":
            me = inv.user(pv.name)
            for grp in inv.groups:
                if me is None or grp.name in me.group_names:
                    continue
                d = eng.identity(pv, "iam:AddUserToGroup", grp.arn)
                if d.result is Tri.NO:
                    continue
                joined = me.model_copy(update={"group_names": [*me.group_names, grp.name]})
                tmp = IamEngine(inv)
                jv = tmp.user_view(joined)
                a, _ = admin_equivalent(tmp, jv)
                m, mev, _ = self._can_modify(jv, jv, engine=tmp, groups_override=joined.group_names)
                gain = a | m
                self.edge(
                    pv.node_id,
                    "admin",
                    "can_escalate_to",
                    "IAM-009",
                    d.result & gain,
                    d.evidence
                    + [
                        f"as a member of {grp.name} it would be admin-equivalent"
                        if a is not Tri.NO
                        else f"as a member of {grp.name} it could rewrite its own permissions"
                    ]
                    + mev,
                    [self.deny_fix(pv, ["iam:AddUserToGroup"], grp.arn, "Stops joining this group.")],
                )

        # IAM-010 update existing Lambda code
        for fn in inv.lambdas:
            upd = eng.identity(pv, "lambda:UpdateFunctionCode", fn.arn)
            if upd.result is Tri.NO:
                continue
            inv_t = eng.identity(pv, "lambda:InvokeFunction", fn.arn).result | self._lambda_public.get(fn.name, Tri.NO)
            invoke = inv_t if inv_t is not Tri.NO else Tri.MAYBE
            self.edge(
                pv.node_id,
                f"lambda:{fn.name}",
                "can_write",
                "IAM-010",
                upd.result & invoke,
                upd.evidence + ["the new code runs with the function's execution role"],
                [self.deny_fix(pv, ["lambda:UpdateFunctionCode"], fn.arn, "Stops replacing the function code.")],
            )

        # DATA-001/002 S3, DATA-004 secrets
        for b in inv.buckets:
            obj = f"{b.arn}/pathbreaker-probe-object"
            refs = frozenset(b.policy_refs)
            rd = eng.access(pv, "s3:GetObject", obj, b.policy, b.policy_unknown, f"bucket policy of {b.name}", refs)
            r = rd.result
            ev = rd.evidence
            if r is Tri.NO and _prefix_grant(pv, b.arn):
                r, ev = (
                    Tri.MAYBE,
                    [f"a policy grants s3:GetObject on part of {b.name} (prefix); sensitive objects may be inside"],
                )
            self.edge(
                pv.node_id,
                f"s3:{b.name}",
                "can_read",
                "DATA-001",
                r,
                ev,
                [self.deny_fix(pv, ["s3:GetObject"], f"{b.arn}/*", "Stops reading the bucket.")],
            )
            wd = eng.access(pv, "s3:PutObject", obj, b.policy, b.policy_unknown, f"bucket policy of {b.name}", refs)
            self.edge(
                pv.node_id,
                f"s3:{b.name}",
                "can_write",
                "DATA-002",
                wd.result,
                wd.evidence,
                [self.deny_fix(pv, ["s3:PutObject"], f"{b.arn}/*", "Stops writing the bucket.")],
            )
        for s in inv.secrets:
            d = eng.access(
                pv,
                "secretsmanager:GetSecretValue",
                s.arn,
                s.policy,
                s.policy_unknown,
                f"resource policy of secret {s.name}",
                frozenset(s.policy_refs),
            )
            t, ev = d.result, d.evidence
            if t is not Tri.NO and s.kms_key_id and "alias/aws/secretsmanager" not in s.kms_key_id:
                t = t & Tri.MAYBE
                ev = ev + [f"secret is encrypted with customer key {s.kms_key_id}; kms:Decrypt not evaluated"]
            self.edge(
                pv.node_id,
                f"secret:{s.name}",
                "can_read",
                "DATA-004",
                t,
                ev,
                [
                    self.deny_fix(
                        pv, ["secretsmanager:GetSecretValue"], secret_arn_pattern(s.arn), "Stops reading the secret."
                    )
                ],
            )

    def _can_modify(
        self,
        pv: PrincipalView,
        target: PrincipalView,
        engine: IamEngine | None = None,
        groups_override: list[str] | None = None,
    ) -> tuple[Tri, list[str], list[tuple[str, str]]]:
        """Can ``pv`` change the permissions of ``target`` enough to make it admin?"""
        eng = engine or self.engine
        inv = self.inv
        checks: list[tuple[str, str, Tri]] = []  # (action, resource, extra factor)
        obj: IamUser | IamRole | None
        if target.kind == "user":
            obj = inv.user(target.name)
            checks += [("iam:PutUserPolicy", target.arn, Tri.YES), ("iam:AttachUserPolicy", target.arn, Tri.YES)]
            groups = groups_override if groups_override is not None else (obj.group_names if obj else [])
            for gname in groups:
                garn = f"arn:aws:iam::{self.acct}:group/{gname}"
                grp = inv.group(gname)
                if grp:
                    garn = grp.arn
                checks += [("iam:PutGroupPolicy", garn, Tri.YES), ("iam:AttachGroupPolicy", garn, Tri.YES)]
        else:
            obj = inv.role(target.name)
            checks += [("iam:PutRolePolicy", target.arn, Tri.YES), ("iam:AttachRolePolicy", target.arn, Tri.YES)]
        managed_arns = set()
        for p in obj.policies if obj else []:
            if p.arn and ":aws:policy/" not in p.arn:
                managed_arns.add(p.arn)
        if target.kind == "user" and obj is not None:
            for gname in groups:
                grp = inv.group(gname)
                for p in grp.policies if grp else []:
                    if p.arn and ":aws:policy/" not in p.arn:
                        managed_arns.add(p.arn)
        for arn in sorted(managed_arns):
            checks.append(("iam:CreatePolicyVersion", arn, Tri.YES))
            # Only useful if an older, more permissive version exists; versions are not collected.
            checks.append(("iam:SetDefaultPolicyVersion", arn, Tri.MAYBE))
        result, ev, used = Tri.NO, [], []
        for action, res, factor in checks:
            d = eng.identity(pv, action, res)
            if d.result is Tri.NO:
                continue
            t = d.result & factor
            result = result | t
            ev += d.evidence
            if factor is Tri.MAYBE:
                ev.append(f"{action} only helps if an older, more permissive version of {res} exists (not collected)")
            used.append((action, res))
        if result is Tri.NO:
            return result, [], []
        # A permissions boundary on the target caps whatever policy is attached.
        bnd = self._boundary_cap(pv, target, eng)
        if bnd is Tri.NO:
            return Tri.NO, [], []
        if bnd is Tri.MAYBE:
            ev.append(f"{target.name} has a permissions boundary that may cap the new permissions")
        return result & bnd, ev, used

    def _boundary_cap(self, pv: PrincipalView, target: PrincipalView, eng: IamEngine) -> Tri:
        if target.boundary_unknown:
            return Tri.MAYBE
        if target.boundary is None:
            return Tri.YES
        b_only = PrincipalView(target.kind, target.name, target.arn, [target.boundary], None, False, target.node_id)
        permissive, _ = admin_equivalent(eng, b_only)
        if permissive is Tri.YES:
            return Tri.YES
        verb = "User" if target.kind == "user" else "Role"
        remove = (
            eng.identity(pv, f"iam:Delete{verb}PermissionsBoundary", target.arn).result
            | eng.identity(pv, f"iam:Put{verb}PermissionsBoundary", target.arn).result
        )
        return permissive | remove

    def _modify_others(self, modify: list[tuple[PrincipalView, PrincipalView, Tri, list[str], list[str]]]) -> None:
        ident = nx.DiGraph()
        for e in self.edges:
            if e.kind in ("can_assume", "can_escalate_to") and e.dst != "admin":
                ident.add_edge(e.src, e.dst)
        for pv, other, t, ev, used in modify:
            if pv.node_id in ident and other.node_id in ident and nx.has_path(ident, pv.node_id, other.node_id):
                chain = nx.shortest_path(ident, pv.node_id, other.node_id)
                keys = [
                    self.deny_fix(pv, [u.split("|")[0]], u.split("|")[1], "Stops rewriting the other principal.")
                    for u in used
                ]
                self.edge(
                    pv.node_id,
                    "admin",
                    "can_escalate_to",
                    "IAM-008",
                    t & Tri.YES,
                    ev + [f"it can already become {other.name} via {' -> '.join(chain)}, then use the new permissions"],
                    keys,
                )

    def _public_data(self) -> None:
        for b in self.inv.buckets:
            t, ev, keys = self.bucket_public_read(b)
            self.edge("internet", f"s3:{b.name}", "can_read", "DATA-003", t, ev, keys)
        for s in self.inv.secrets:
            if s.policy is None:
                continue
            d = self.engine.anonymous_access(
                "secretsmanager:GetSecretValue", s.arn, s.policy, f"resource policy of secret {s.name}"
            )
            # "*" means any AWS principal (signed requests), not anonymous HTTP; and the default
            # aws/secretsmanager key cannot be used cross-account. So at most "possible".
            self.edge("internet", f"secret:{s.name}", "can_read", "DATA-006", d.result & Tri.MAYBE, d.evidence)

    def bucket_public_read(self, b: Bucket) -> tuple[Tri, list[str], list[str]]:
        ev: list[str] = []
        obj = f"{b.arn}/pathbreaker-probe-object"
        if b.policy_unknown:
            pol = Tri.MAYBE
            ev.append(f"bucket policy of {b.name} unknown before apply")
        else:
            d = self.engine.anonymous_access("s3:GetObject", obj, b.policy, f"bucket policy of {b.name}")
            pol, ev = d.result, ev + d.evidence
        acl = Tri.of(b.acl_public_read)
        if acl is not Tri.NO:
            ev.append(f"bucket ACL of {b.name} {'grants' if acl is Tri.YES else 'may grant'} public READ")
        if pol is Tri.NO and acl is Tri.NO:
            return Tri.NO, [], []

        def flag(name: str) -> Tri:
            bucket_level = Tri.NO
            if b.public_access_block_unknown:
                bucket_level = Tri.MAYBE
            elif b.public_access_block is not None:
                bucket_level = Tri.of(getattr(b.public_access_block, name))
            acct = Tri.MAYBE
            if self.inv.account_public_access_block_known:
                pab = self.inv.account_public_access_block
                acct = Tri.of(getattr(pab, name)) if pab else Tri.NO
            return bucket_level | acct

        pol_blocked = flag("restrict_public_buckets") | flag("block_public_policy")
        acl_blocked = flag("ignore_public_acls") | flag("block_public_acls")
        if not self.inv.account_public_access_block_known:
            ev.append("account-level S3 Block Public Access is not visible in a Terraform plan")
        result = (pol & ~pol_blocked) | (acl & ~acl_blocked)
        if result is Tri.NO:
            return Tri.NO, [], []
        ev.append(
            "S3 Block Public Access "
            + ("is off for this bucket" if pol_blocked is Tri.NO and acl_blocked is Tri.NO else "might not block it")
        )
        pab_tf = b.public_access_block.tf_address if b.public_access_block else None
        key = self.fix(
            f"s3-bpa|s3:{b.name}",
            f"Turn on S3 Block Public Access for {b.name}",
            f"s3:{b.name}",
            template="s3_block_public_access",
            params={"bucket": b.name, "bucket_tf": b.tf_address, "pab_tf": pab_tf},
            guidance="Also enable account-level Block Public Access unless a bucket must be a public website.",
        )
        return result, ev, [key]

    # ---- findings -----------------------------------------------------------------------
    def _findings(self, views: list[PrincipalView]) -> None:
        inv = self.inv
        for sg in inv.security_groups:
            open_rules = [r for r in sg.ingress if r.cidr in ("0.0.0.0/0", "::/0")]
            if open_rules:
                self.finding(
                    "SG_OPEN_TO_INTERNET",
                    f"sg:{sg.name}",
                    Tri.YES,
                    [f"{r.protocol}/{r.from_port}-{r.to_port} from {r.cidr}" for r in open_rules],
                )
        for inst in inv.instances:
            if inst.state in ("terminated", "shutting-down"):
                continue
            self.finding(
                "INSTANCE_PUBLIC_IP",
                f"ec2:{inst.name}",
                Tri.of(inst.public_ip) if inst.public_ip is not False else Tri.NO,
                [f"instance {inst.name} has a public IPv4 address"],
            )
        for b in inv.buckets:
            t, ev, _ = self.bucket_public_read(b)
            self.finding("S3_PUBLIC_READ", f"s3:{b.name}", t, ev)
        for fn in inv.lambdas:
            t = self._lambda_public.get(fn.name, Tri.NO)
            self.finding("LAMBDA_PUBLIC", f"lambda:{fn.name}", t, [f"function {fn.name} is publicly invokable"])
        for v in views:
            a, ev = self.admin[v.node_id]
            self.finding("IAM_ADMIN_EQUIVALENT", v.node_id, a, ev)
            best = Tri.NO
            evs: list[str] = []
            for e in self.edges:
                if e.src == v.node_id and e.rule in ESCALATION_RULES:
                    best = best | (Tri.YES if e.confidence is Confidence.CONFIRMED else Tri.MAYBE)
                    evs.append(f"{e.rule}: {RULES[e.rule]} -> {e.dst}")
            if a is not Tri.YES:
                self.finding("IAM_PRIVESC_PERMISSION", v.node_id, best, evs)


def _prefix_grant(pv: PrincipalView, bucket_arn: str) -> bool:
    for _, doc in pv.policies:
        if doc is None:
            continue
        for st in doc.statements:
            if st.effect != "Allow" or not st.actions:
                continue
            reads = any(a.lower() in ("s3:getobject", "s3:get*", "s3:*", "*") for a in st.actions)
            if reads and any(r.startswith(bucket_arn + "/") and r != bucket_arn + "/*" for r in st.resources or []):
                return True
    return False


def _gap(service: str, resource: str, reason: str) -> Any:
    from pathbreaker.core.model import Gap

    return Gap(service=service, resource=resource, reason=reason)


def build_graph(inv: Inventory) -> AttackGraph:
    return _Builder(inv.model_copy(deep=True)).run()


__all__ = [
    "ANONYMOUS",
    "RULES",
    "FINDING_CATEGORIES",
    "AttackGraph",
    "Edge",
    "Finding",
    "FixCandidate",
    "build_graph",
    "is_public_cidr",
]

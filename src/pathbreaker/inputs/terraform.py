"""Terraform ``show -json`` output (plan or state) → :class:`Inventory`.

Plan mode: values that Terraform only learns after apply (ids, ARNs, policy JSON built from
ARNs) are *unknown*. They are resolved from the configuration's ``references`` where that is
sound (an ``id`` reference to a resource we know), predicted where AWS makes them deterministic
(IAM/S3/Lambda ARNs from names), and otherwise kept unknown and recorded as a gap.

State mode (``terraform show -json`` after an apply, e.g. into the moto simulator) has every
value, so nothing needs resolving.

Only resource types listed in :data:`MODELLED` are read; any other ``aws_*`` type is reported as
"not assessed" so that a missing type is never silently treated as safe.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Literal, cast

from pathbreaker.core.model import (
    AttachedPolicy,
    Bucket,
    Gap,
    IamGroup,
    IamRole,
    IamUser,
    Instance,
    InstanceProfile,
    InternetGateway,
    Inventory,
    LambdaFunction,
    ManagedPolicy,
    NaclEntry,
    NetworkAcl,
    PolicyDocument,
    PublicAccessBlock,
    Route,
    RouteTable,
    Secret,
    SecurityGroup,
    SgRule,
    Statement,
    Subnet,
    Vpc,
)
from pathbreaker.core.policy import try_parse_policy

MODELLED = {
    "aws_iam_user",
    "aws_iam_role",
    "aws_iam_group",
    "aws_iam_policy",
    "aws_iam_user_policy",
    "aws_iam_role_policy",
    "aws_iam_group_policy",
    "aws_iam_user_policy_attachment",
    "aws_iam_role_policy_attachment",
    "aws_iam_group_policy_attachment",
    "aws_iam_policy_attachment",
    "aws_iam_group_membership",
    "aws_iam_user_group_membership",
    "aws_iam_instance_profile",
    "aws_vpc",
    "aws_subnet",
    "aws_internet_gateway",
    "aws_route_table",
    "aws_route",
    "aws_route_table_association",
    "aws_main_route_table_association",
    "aws_security_group",
    "aws_vpc_security_group_ingress_rule",
    "aws_security_group_rule",
    "aws_network_acl",
    "aws_network_acl_rule",
    "aws_network_acl_association",
    "aws_default_network_acl",
    "aws_instance",
    "aws_eip",
    "aws_eip_association",
    "aws_s3_bucket",
    "aws_s3_bucket_policy",
    "aws_s3_bucket_public_access_block",
    "aws_s3_bucket_acl",
    "aws_s3_bucket_ownership_controls",
    "aws_s3_account_public_access_block",
    "aws_secretsmanager_secret",
    "aws_secretsmanager_secret_policy",
    "aws_lambda_function",
    "aws_lambda_function_url",
    "aws_lambda_permission",
}
# Types that cannot change reachability or permissions in our model.
IRRELEVANT = {
    "aws_vpc_security_group_egress_rule",
    "aws_s3_object",
    "aws_secretsmanager_secret_version",
    "aws_cloudwatch_log_group",
    "aws_key_pair",
    "aws_iam_access_key",
    "aws_budgets_budget",
    "aws_s3_bucket_versioning",
    "aws_s3_bucket_server_side_encryption_configuration",
}

Source = Literal["aws", "terraform-plan", "terraform-state", "fixture"]


def _action(v: Any) -> Literal["allow", "deny"]:
    return "deny" if str(v).lower() == "deny" else "allow"


_IDX = re.compile(r"\[[^\]]*\]")


@dataclass
class TfResource:
    address: str
    type: str
    name: str
    values: dict[str, Any]
    unknown: dict[str, Any] = field(default_factory=dict)
    expressions: dict[str, Any] = field(default_factory=dict)
    module: str = ""

    def known(self, attr: str) -> Any:
        v = self.values.get(attr)
        if v is None and self.unknown.get(attr):
            return None
        return v

    def is_unknown(self, attr: str) -> bool:
        return self.values.get(attr) is None and bool(self.unknown.get(attr))

    def refs(self, attr: str) -> list[str]:
        """Resource addresses referenced by ``attr`` in the configuration."""
        expr = self.expressions.get(attr)
        out: list[str] = []

        def walk(e: Any) -> None:
            if isinstance(e, dict):
                for r in e.get("references", []) or []:
                    addr = _ref_to_address(r, self.module)
                    if addr and addr not in out:
                        out.append(addr)
                for k, v in e.items():
                    if k != "references":
                        walk(v)
            elif isinstance(e, list):
                for x in e:
                    walk(x)

        walk(expr)
        return out


def _ref_to_address(ref: str, module: str) -> str | None:
    parts = _IDX.sub("", ref).split(".")
    if parts[0] in ("var", "local", "path", "each", "count", "self", "data", "terraform"):
        return None
    if parts[0] == "module" and len(parts) >= 4:
        return ".".join(parts[:4])
    if len(parts) >= 2 and parts[0].startswith("aws_"):
        return (module + "." if module else "") + ".".join(parts[:2])
    return None


def _walk_modules(mod: dict[str, Any], out: list[dict[str, Any]], prefix: str = "") -> None:
    for r in mod.get("resources", []) or []:
        out.append({**r, "_module": prefix})
    for child in mod.get("child_modules", []) or []:
        _walk_modules(child, out, child.get("address", ""))


def _walk_config(mod: dict[str, Any], out: dict[str, dict[str, Any]], prefix: str = "") -> None:
    for r in mod.get("resources", []) or []:
        out[(prefix + "." if prefix else "") + r["address"]] = r.get("expressions", {})
    for name, call in (mod.get("module_calls", {}) or {}).items():
        _walk_config(call.get("module", {}), out, (prefix + "." if prefix else "") + f"module.{name}")


def load_resources(doc: dict[str, Any]) -> tuple[str, list[TfResource]]:
    """Return (mode, resources) from ``terraform show -json`` output."""
    raw: list[dict[str, Any]] = []
    if "planned_values" in doc:
        mode = "terraform-plan"
        _walk_modules(doc["planned_values"].get("root_module", {}), raw)
        unknown = {
            rc["address"]: (rc.get("change", {}) or {}).get("after_unknown") or {}
            for rc in doc.get("resource_changes", []) or []
        }
        config: dict[str, dict[str, Any]] = {}
        _walk_config((doc.get("configuration", {}) or {}).get("root_module", {}), config)
    elif "values" in doc:
        mode = "terraform-state"
        _walk_modules((doc.get("values") or {}).get("root_module", {}), raw)
        unknown, config = {}, {}
    else:
        raise ValueError("not terraform show -json output (no planned_values or values)")
    out = []
    for r in raw:
        if r.get("mode", "managed") != "managed":
            continue
        addr = r["address"]
        base = _IDX.sub("", addr)
        unk = unknown.get(addr, {})
        out.append(
            TfResource(
                addr,
                r["type"],
                r["name"],
                r.get("values") or {},
                unk if isinstance(unk, dict) else {},
                config.get(base, {}),
                r.get("_module", ""),
            )
        )
    return mode, out


class _Normaliser:
    def __init__(self, resources: list[TfResource], mode: str, account_id: str, region: str) -> None:
        self.rs = resources
        self.mode = mode
        self.acct = account_id
        self.region = region
        self.by_addr = {r.address: r for r in resources}
        for r in resources:
            self.by_addr.setdefault(_IDX.sub("", r.address), r)
        self.gaps: list[Gap] = []

    # ---- generic helpers ----------------------------------------------------------------
    def of_type(self, *types: str) -> list[TfResource]:
        return [r for r in self.rs if r.type in types]

    def ref_of(self, r: TfResource, attr: str, *types: str) -> TfResource | None:
        for a in r.refs(attr):
            t = self.by_addr.get(a)
            if t is not None and (not types or t.type in types):
                return t
        return None

    def refs_of(self, r: TfResource, attr: str, *types: str) -> list[TfResource]:
        out = []
        for a in r.refs(attr):
            t = self.by_addr.get(a)
            if t is not None and (not types or t.type in types):
                out.append(t)
        return out

    def rid(self, r: TfResource) -> str:
        v = r.values.get("id")
        return str(v) if v else f"tf:{r.address}"

    def id_value(self, r: TfResource, attr: str, *types: str) -> str | None:
        """An attribute that holds another resource's id: value if known, else via reference."""
        v = r.known(attr)
        if isinstance(v, str) and v:
            return v
        ref = self.ref_of(r, attr, *types)
        return self.rid(ref) if ref else None

    def id_list(self, r: TfResource, attr: str, *types: str) -> tuple[list[str], bool]:
        v = r.known(attr)
        if isinstance(v, list) and v and all(isinstance(x, str) for x in v):
            return list(v), False
        refs = self.refs_of(r, attr, *types)
        if refs:
            return [self.rid(t) for t in refs], False
        if r.is_unknown(attr):
            return [], True
        return [], False

    def name_value(self, r: TfResource, attr: str, target_attr: str, *types: str) -> str | None:
        v = r.known(attr)
        if isinstance(v, str) and v:
            return v.rsplit("/", 1)[-1] if v.startswith("arn:") else v
        t = self.ref_of(r, attr, *types)
        if t is not None:
            n = t.known(target_attr)
            return str(n) if n else None
        return None

    def tags(self, r: TfResource) -> dict[str, str]:
        out: dict[str, str] = {}
        for k in ("tags_all", "tags"):
            v = r.values.get(k)
            if isinstance(v, dict):
                out.update({str(a): str(b) for a, b in v.items()})
        return out

    def policy(self, r: TfResource, attr: str, label: str) -> tuple[PolicyDocument | None, bool, list[str]]:
        """(document, unknown, referenced principal ARNs)."""
        v = r.known(attr)
        if isinstance(v, str) and v.strip():
            doc = try_parse_policy(v)
            if doc is None:
                self.gaps.append(Gap(service="iam", resource=label, reason="policy JSON could not be parsed"))
                return None, True, []
            return doc, False, []
        if r.is_unknown(attr) or (v is None and attr in r.expressions):
            self.gaps.append(
                Gap(
                    service="iam",
                    resource=label,
                    reason="policy depends on values known only after apply (use --resolve sim)",
                )
            )
            refs = [self.principal_arn(t) for t in self.refs_of(r, attr, "aws_iam_user", "aws_iam_role")]
            return None, True, [x for x in refs if x]
        return None, False, []

    # ---- ARNs -------------------------------------------------------------------------------
    def iam_arn(self, r: TfResource, kind: str) -> str:
        v = r.known("arn")
        if isinstance(v, str) and v:
            return v
        path = r.known("path") or "/"
        return f"arn:aws:iam::{self.acct}:{kind}{path}{r.known('name')}"

    def principal_arn(self, r: TfResource) -> str | None:
        if r.type == "aws_iam_user":
            return self.iam_arn(r, "user")
        if r.type == "aws_iam_role":
            return self.iam_arn(r, "role")
        return None

    def policy_arn(self, r: TfResource, attr: str = "policy_arn") -> tuple[str | None, TfResource | None]:
        v = r.known(attr)
        if isinstance(v, str) and v:
            t = next((p for p in self.of_type("aws_iam_policy") if p.values.get("arn") == v), None)
            return v, t
        t = self.ref_of(r, attr, "aws_iam_policy")
        if t is not None:
            return self.iam_arn(t, "policy"), t
        return None, None

    # ---- build ------------------------------------------------------------------------------
    def run(self) -> Inventory:
        inv = Inventory(
            source=cast(Source, self.mode),
            account_id=self.acct,
            region=self.region,
            implicit_vpc_defaults=True,
        )
        self._iam(inv)
        self._network(inv)
        self._data(inv)
        self._lambda(inv)
        for r in self.rs:
            if r.type.startswith("aws_") and r.type not in MODELLED and r.type not in IRRELEVANT:
                self.gaps.append(
                    Gap(
                        service=r.type.split("_")[1],
                        resource=r.address,
                        reason=f"resource type {r.type} is not modelled",
                    )
                )
        inv.gaps = self.gaps
        return inv

    def _iam(self, inv: Inventory) -> None:
        managed: dict[str, ManagedPolicy] = {}
        for r in self.of_type("aws_iam_policy"):
            arn = self.iam_arn(r, "policy")
            doc, unknown, _ = self.policy(r, "policy", r.address)
            managed[arn] = ManagedPolicy(arn=arn, name=str(r.known("name")), document=doc, tf_address=r.address)
        inv.managed_policies = list(managed.values())

        def attached(arn: str) -> AttachedPolicy:
            mp = managed.get(arn)
            aws = ":aws:policy/" in arn
            return AttachedPolicy(
                name=arn.rsplit("/", 1)[-1],
                arn=arn,
                kind="aws_managed" if aws else "managed",
                document=mp.document if mp else None,
            )

        users: dict[str, IamUser] = {}
        for r in self.of_type("aws_iam_user"):
            name = str(r.known("name"))
            u = IamUser(name=name, arn=self.iam_arn(r, "user"), tags=self.tags(r), tf_address=r.address)
            barn, _ = self.policy_arn(r, "permissions_boundary")
            if barn:
                u.boundary = attached(barn)
            elif r.is_unknown("permissions_boundary"):
                u.boundary_unknown = True
            users[name] = u
        roles: dict[str, IamRole] = {}
        for r in self.of_type("aws_iam_role"):
            name = str(r.known("name"))
            doc, unknown, refs = self.policy(r, "assume_role_policy", r.address)
            role = IamRole(
                name=name,
                arn=self.iam_arn(r, "role"),
                trust_policy=doc,
                trust_policy_refs=refs,
                tags=self.tags(r),
                tf_address=r.address,
            )
            barn, _ = self.policy_arn(r, "permissions_boundary")
            if barn:
                role.boundary = attached(barn)
            elif r.is_unknown("permissions_boundary"):
                role.boundary_unknown = True
            for ip in r.values.get("inline_policy") or []:
                if isinstance(ip, dict) and ip.get("name"):
                    pdoc = try_parse_policy(ip.get("policy"))
                    role.policies.append(AttachedPolicy(name=str(ip["name"]), kind="inline", document=pdoc))
            for arn in r.values.get("managed_policy_arns") or []:
                role.policies.append(attached(str(arn)))
            roles[name] = role
        groups: dict[str, IamGroup] = {}
        for r in self.of_type("aws_iam_group"):
            name = str(r.known("name"))
            groups[name] = IamGroup(name=name, arn=self.iam_arn(r, "group"), tf_address=r.address)

        def add(container: IamUser | IamRole | IamGroup | None, pol: AttachedPolicy) -> None:
            if container is None:
                return
            if any(
                (p.arn and p.arn == pol.arn) or (p.kind == pol.kind == "inline" and p.name == pol.name)
                for p in container.policies
            ):
                return
            container.policies.append(pol)

        for r in self.of_type("aws_iam_user_policy", "aws_iam_role_policy", "aws_iam_group_policy"):
            kind = r.type.split("_")[2]
            target = self.name_value(r, kind, "name", f"aws_iam_{kind}")
            doc, unknown, _ = self.policy(r, "policy", r.address)
            pol = AttachedPolicy(name=str(r.known("name") or r.address), kind="inline", document=doc)
            if unknown:
                pol.document = None
            add(self._pick(kind, target, users, roles, groups), pol)
        for r in self.of_type(
            "aws_iam_user_policy_attachment", "aws_iam_role_policy_attachment", "aws_iam_group_policy_attachment"
        ):
            kind = r.type.split("_")[2]
            target = self.name_value(r, kind, "name", f"aws_iam_{kind}")
            parn, _ = self.policy_arn(r)
            if not parn:
                self.gaps.append(Gap(service="iam", resource=r.address, reason="attached policy unknown"))
                continue
            add(self._pick(kind, target, users, roles, groups), attached(parn))
        for r in self.of_type("aws_iam_policy_attachment"):
            parn, _ = self.policy_arn(r)
            if not parn:
                continue
            for attr, kind in (("users", "user"), ("roles", "role"), ("groups", "group")):
                names = r.known(attr) or [x.known("name") for x in self.refs_of(r, attr, f"aws_iam_{kind}")]
                for n in names or []:
                    add(self._pick(kind, str(n), users, roles, groups), attached(parn))
        for r in self.of_type("aws_iam_group_membership"):
            gname = self.name_value(r, "group", "name", "aws_iam_group")
            names = r.known("users") or [x.known("name") for x in self.refs_of(r, "users", "aws_iam_user")]
            for n in names or []:
                if str(n) in users and gname:
                    users[str(n)].group_names.append(gname)
                    if gname in groups:
                        groups[gname].members.append(str(n))
        for r in self.of_type("aws_iam_user_group_membership"):
            uname = self.name_value(r, "user", "name", "aws_iam_user")
            gnames = r.known("groups") or [x.known("name") for x in self.refs_of(r, "groups", "aws_iam_group")]
            for gn in gnames or []:
                if uname and uname in users:
                    users[uname].group_names.append(str(gn))
        for r in self.of_type("aws_iam_instance_profile"):
            name = str(r.known("name"))
            rname = self.name_value(r, "role", "name", "aws_iam_role")
            inv.instance_profiles.append(
                InstanceProfile(
                    name=name,
                    arn=self.iam_arn(r, "instance-profile"),
                    role_names=[rname] if rname else [],
                    role_unknown=rname is None and r.is_unknown("role"),
                )
            )
        inv.users, inv.roles, inv.groups = list(users.values()), list(roles.values()), list(groups.values())

    @staticmethod
    def _pick(
        kind: str, name: str | None, users: dict[str, IamUser], roles: dict[str, IamRole], groups: dict[str, IamGroup]
    ) -> IamUser | IamRole | IamGroup | None:
        if not name:
            return None
        if kind == "user":
            return users.get(name)
        if kind == "role":
            return roles.get(name)
        return groups.get(name)

    def _network(self, inv: Inventory) -> None:
        for r in self.of_type("aws_vpc"):
            inv.vpcs.append(Vpc(id=self.rid(r), name=self.tags(r).get("Name"), cidr=r.known("cidr_block")))
        for r in self.of_type("aws_internet_gateway"):
            inv.internet_gateways.append(InternetGateway(id=self.rid(r), vpc_id=self.id_value(r, "vpc_id", "aws_vpc")))
        for r in self.of_type("aws_subnet"):
            mpi = r.known("map_public_ip_on_launch")
            inv.subnets.append(
                Subnet(
                    id=self.rid(r),
                    name=self.tags(r).get("Name"),
                    vpc_id=self.id_value(r, "vpc_id", "aws_vpc"),
                    map_public_ip_on_launch=None if r.is_unknown("map_public_ip_on_launch") else bool(mpi),
                )
            )
        rts: dict[str, RouteTable] = {}
        for r in self.of_type("aws_route_table"):
            rt = RouteTable(
                id=self.rid(r),
                name=self.tags(r).get("Name"),
                vpc_id=self.id_value(r, "vpc_id", "aws_vpc"),
                tf_address=r.address,
            )
            route_refs = self.refs_of(r, "route")
            for rv in r.values.get("route") or []:
                rt.routes.append(self._route(rv, route_refs))
            rts[rt.id] = rt
        for r in self.of_type("aws_route"):
            rt_id = self.id_value(r, "route_table_id", "aws_route_table")
            if rt_id in rts:
                refs = self.refs_of(r, "gateway_id") + self.refs_of(r, "nat_gateway_id")
                rv = {k: r.values.get(k) for k in ("gateway_id", "nat_gateway_id", "transit_gateway_id")}
                rv["cidr_block"] = r.known("destination_cidr_block")
                if r.is_unknown("gateway_id"):
                    rv["gateway_id"] = None
                rts[rt_id].routes.append(self._route(rv, refs))
        for r in self.of_type("aws_route_table_association"):
            rt_id = self.id_value(r, "route_table_id", "aws_route_table")
            sn = self.id_value(r, "subnet_id", "aws_subnet")
            if rt_id in rts and sn:
                rts[rt_id].subnet_ids.append(sn)
        for r in self.of_type("aws_main_route_table_association"):
            rt_id = self.id_value(r, "route_table_id", "aws_route_table")
            if rt_id in rts:
                rts[rt_id].is_main = True
        inv.route_tables = list(rts.values())

        sgs: dict[str, SecurityGroup] = {}
        for r in self.of_type("aws_security_group"):
            sg = SecurityGroup(
                id=self.rid(r),
                name=str(r.known("name") or r.name),
                vpc_id=self.id_value(r, "vpc_id", "aws_vpc"),
                tf_address=r.address,
            )
            ing = r.values.get("ingress")
            if isinstance(ing, list):
                for rule in ing:
                    sg.ingress += _sg_rules(rule, r.address)
            elif "ingress" in r.expressions:
                sg.ingress_unknown = True
            sgs[sg.id] = sg
        for r in self.of_type("aws_vpc_security_group_ingress_rule"):
            gid = self.id_value(r, "security_group_id", "aws_security_group")
            if gid in sgs:
                for c in ("cidr_ipv4", "cidr_ipv6"):
                    if r.known(c):
                        sgs[gid].ingress.append(
                            SgRule(
                                protocol=str(r.known("ip_protocol")),
                                from_port=r.known("from_port"),
                                to_port=r.known("to_port"),
                                cidr=str(r.known(c)),
                                tf_address=r.address,
                            )
                        )
                if r.is_unknown("cidr_ipv4"):
                    sgs[gid].ingress_unknown = True
        for r in self.of_type("aws_security_group_rule"):
            if r.known("type") != "ingress":
                continue
            gid = self.id_value(r, "security_group_id", "aws_security_group")
            if gid in sgs:
                sgs[gid].ingress += _sg_rules(r.values, r.address)
        inv.security_groups = list(sgs.values())

        nacls: list[NetworkAcl] = []
        for r in self.of_type("aws_network_acl", "aws_default_network_acl"):
            subnet_ids, _ = self.id_list(r, "subnet_ids", "aws_subnet")
            n = NetworkAcl(
                id=self.rid(r),
                vpc_id=self.id_value(r, "vpc_id", "aws_vpc"),
                subnet_ids=subnet_ids,
                is_default=r.type == "aws_default_network_acl",
            )
            for egress, attr in ((False, "ingress"), (True, "egress")):
                for e in r.values.get(attr) or []:
                    n.entries.append(
                        NaclEntry(
                            rule_no=int(e["rule_no"]),
                            egress=egress,
                            protocol=str(e["protocol"]),
                            from_port=e.get("from_port"),
                            to_port=e.get("to_port"),
                            cidr=e.get("cidr_block") or e.get("ipv6_cidr_block") or "0.0.0.0/0",
                            action=_action(e["action"]),
                        )
                    )
            nacls.append(n)
        for r in self.of_type("aws_network_acl_rule"):
            nid = self.id_value(r, "network_acl_id", "aws_network_acl")
            for n in nacls:
                if n.id == nid:
                    n.entries.append(
                        NaclEntry(
                            rule_no=int(r.known("rule_number")),
                            egress=bool(r.known("egress")),
                            protocol=str(r.known("protocol")),
                            from_port=r.known("from_port"),
                            to_port=r.known("to_port"),
                            cidr=str(r.known("cidr_block") or "0.0.0.0/0"),
                            action=_action(r.known("rule_action")),
                        )
                    )
        for r in self.of_type("aws_network_acl_association"):
            nid = self.id_value(r, "network_acl_id", "aws_network_acl")
            sn = self.id_value(r, "subnet_id", "aws_subnet")
            for n in nacls:
                if n.id == nid and sn:
                    n.subnet_ids.append(sn)
        inv.network_acls = nacls

        eip_targets: set[str] = set()
        for r in self.of_type("aws_eip"):
            t = self.ref_of(r, "instance", "aws_instance")
            if t:
                eip_targets.add(t.address)
            elif r.known("instance"):
                eip_targets.add(str(r.known("instance")))
        for r in self.of_type("aws_eip_association"):
            t = self.ref_of(r, "instance_id", "aws_instance")
            if t:
                eip_targets.add(t.address)
        for r in self.of_type("aws_instance"):
            name = self.tags(r).get("Name") or str(r.values.get("id") or r.address)
            subnet_id = self.id_value(r, "subnet_id", "aws_subnet")
            sgids, sg_unknown = self.id_list(r, "vpc_security_group_ids", "aws_security_group")
            if not sgids:
                names = r.known("security_groups") or []
                sgids = [g.id for g in inv.security_groups if g.name in names]
            if not sgids and not sg_unknown:
                # An instance always has at least one security group (the VPC default if none is
                # configured). Which one, and its rules, is not in this input: not assessed.
                sg_unknown = True
                self.gaps.append(
                    Gap(service="ec2", resource=r.address, reason="no security group listed; the VPC default applies")
                )
            pub: bool | None
            if r.address in eip_targets or r.values.get("id") in eip_targets or r.known("public_ip"):
                pub = True
            elif self.mode == "terraform-state":
                pub = bool(r.known("public_ip"))
            elif isinstance(r.known("associate_public_ip_address"), bool):
                pub = bool(r.known("associate_public_ip_address"))
            else:
                subnet = inv.subnet(subnet_id)
                pub = subnet.map_public_ip_on_launch if subnet else None
            profile = self.name_value(r, "iam_instance_profile", "name", "aws_iam_instance_profile")
            inv.instances.append(
                Instance(
                    id=self.rid(r),
                    name=name,
                    subnet_id=subnet_id,
                    security_group_ids=sgids,
                    security_groups_unknown=sg_unknown,
                    public_ip=pub,
                    instance_profile=profile,
                    instance_profile_unknown=profile is None and r.is_unknown("iam_instance_profile"),
                    state=str(r.values.get("instance_state") or "running"),
                    tags=self.tags(r),
                    tf_address=r.address,
                )
            )

    def _route(self, rv: dict[str, Any], refs: list[TfResource]) -> Route:
        dest = rv.get("cidr_block") or rv.get("ipv6_cidr_block") or rv.get("destination_prefix_list_id") or "?"
        gw = rv.get("gateway_id")
        if isinstance(gw, str) and gw:
            if gw == "local":
                return Route(destination=dest, target=gw, target_kind="local")
            return Route(destination=dest, target=gw, target_kind="igw" if gw.startswith("igw-") else "other")
        if rv.get("nat_gateway_id"):
            return Route(destination=dest, target=str(rv["nat_gateway_id"]), target_kind="nat")
        igws = [t for t in refs if t.type == "aws_internet_gateway"]
        others = [
            t
            for t in refs
            if t.type
            in ("aws_nat_gateway", "aws_ec2_transit_gateway", "aws_vpc_peering_connection", "aws_network_interface")
        ]
        if igws and not others:
            return Route(destination=dest, target=self.rid(igws[0]), target_kind="igw")
        if others and not igws:
            return Route(destination=dest, target=self.rid(others[0]), target_kind="other")
        return Route(destination=dest, target="unknown", target_kind="unknown")

    def _data(self, inv: Inventory) -> None:
        buckets: dict[str, Bucket] = {}
        for r in self.of_type("aws_s3_bucket"):
            name = str(r.known("bucket") or r.address)
            b = Bucket(name=name, arn=f"arn:aws:s3:::{name}", tags=self.tags(r), tf_address=r.address)
            if r.known("policy"):
                b.policy, b.policy_unknown, b.policy_refs = self.policy(r, "policy", r.address)
            buckets[name] = b
        ownership: dict[str, str] = {}
        for r in self.of_type("aws_s3_bucket_ownership_controls"):
            bn = self.name_value(r, "bucket", "bucket", "aws_s3_bucket")
            rule = (r.values.get("rule") or [{}])[0]
            if bn:
                ownership[bn] = str(rule.get("object_ownership", "BucketOwnerEnforced"))
        for r in self.of_type("aws_s3_bucket_policy"):
            bn = self.name_value(r, "bucket", "bucket", "aws_s3_bucket")
            if bn in buckets:
                b = buckets[bn]
                b.policy, b.policy_unknown, b.policy_refs = self.policy(r, "policy", r.address)
        for r in self.of_type("aws_s3_bucket_public_access_block"):
            bn = self.name_value(r, "bucket", "bucket", "aws_s3_bucket")
            if bn in buckets:
                buckets[bn].public_access_block = PublicAccessBlock(
                    **{
                        k: r.known(k)
                        for k in (
                            "block_public_acls",
                            "ignore_public_acls",
                            "block_public_policy",
                            "restrict_public_buckets",
                        )
                    },
                    tf_address=r.address,
                )
        for r in self.of_type("aws_s3_bucket_acl"):
            bn = self.name_value(r, "bucket", "bucket", "aws_s3_bucket")
            if bn in buckets:
                acl = r.known("acl")
                public = acl in ("public-read", "public-read-write")
                for g in (r.values.get("access_control_policy") or [{}])[0].get("grant") or []:
                    for gr in g.get("grantee") or []:
                        if "AllUsers" in str(gr.get("uri", "")) and g.get("permission") in ("READ", "FULL_CONTROL"):
                            public = True
                # New buckets default to BucketOwnerEnforced, which disables ACLs entirely.
                if ownership.get(bn, "BucketOwnerEnforced") == "BucketOwnerEnforced":
                    public = False
                buckets[bn].acl_public_read = public
        acct = self.of_type("aws_s3_account_public_access_block")
        if acct:
            r = acct[0]
            inv.account_public_access_block = PublicAccessBlock(
                **{
                    k: r.known(k)
                    for k in (
                        "block_public_acls",
                        "ignore_public_acls",
                        "block_public_policy",
                        "restrict_public_buckets",
                    )
                }
            )
            inv.account_public_access_block_known = True
        inv.buckets = list(buckets.values())

        secrets: dict[str, Secret] = {}
        for r in self.of_type("aws_secretsmanager_secret"):
            name = str(r.known("name") or r.address)
            arn = r.known("arn") or f"arn:aws:secretsmanager:{self.region}:{self.acct}:secret:{name}-PbPlan"
            s = Secret(
                name=name,
                arn=str(arn),
                kms_key_id=r.known("kms_key_id") or None,
                tags=self.tags(r),
                tf_address=r.address,
            )
            if r.known("policy"):
                s.policy, s.policy_unknown, s.policy_refs = self.policy(r, "policy", r.address)
            secrets[r.address] = s
        for r in self.of_type("aws_secretsmanager_secret_policy"):
            t = self.ref_of(r, "secret_arn", "aws_secretsmanager_secret")
            target = (
                secrets.get(t.address)
                if t
                else next((s for s in secrets.values() if s.arn == r.known("secret_arn")), None)
            )
            if target:
                target.policy, target.policy_unknown, target.policy_refs = self.policy(r, "policy", r.address)
        inv.secrets = list(secrets.values())

    def _lambda(self, inv: Inventory) -> None:
        fns: dict[str, LambdaFunction] = {}
        for r in self.of_type("aws_lambda_function"):
            name = str(r.known("function_name"))
            arn = r.known("arn") or f"arn:aws:lambda:{self.region}:{self.acct}:function:{name}"
            role_arn = r.known("role")
            if not role_arn:
                t = self.ref_of(r, "role", "aws_iam_role")
                role_arn = self.iam_arn(t, "role") if t else None
            fns[name] = LambdaFunction(
                name=name,
                arn=str(arn),
                role_arn=role_arn,
                role_unknown=role_arn is None,
                tags=self.tags(r),
                tf_address=r.address,
            )
        for r in self.of_type("aws_lambda_function_url"):
            fn = self.name_value(r, "function_name", "function_name", "aws_lambda_function")
            if fn in fns:
                fns[fn].url_auth_type = str(r.known("authorization_type"))
                fns[fn].url_tf_address = r.address
        statements: dict[str, list[Statement]] = {}
        for r in self.of_type("aws_lambda_permission"):
            fn = self.name_value(r, "function_name", "function_name", "aws_lambda_function")
            if fn not in fns:
                continue
            principal = str(r.known("principal") or "")
            if not principal:
                fns[fn].policy_unknown = True
                continue
            if principal == "*":
                pblock = {"*": ["*"]}
            elif principal.endswith(".amazonaws.com"):
                pblock = {"Service": [principal]}
            else:
                pblock = {"AWS": [principal]}
            conds: dict[str, dict[str, list[str]]] = {}
            if r.known("function_url_auth_type"):
                conds["StringEquals"] = {"lambda:FunctionUrlAuthType": [str(r.known("function_url_auth_type"))]}
            if r.known("source_arn"):
                conds["ArnLike"] = {"AWS:SourceArn": [str(r.known("source_arn"))]}
            if r.known("source_account"):
                conds.setdefault("StringEquals", {})["AWS:SourceAccount"] = [str(r.known("source_account"))]
            statements.setdefault(fn, []).append(
                Statement(
                    sid=r.known("statement_id"),
                    effect="Allow",
                    actions=[str(r.known("action"))],
                    resources=[fns[fn].arn],
                    principals=pblock,
                    conditions=conds,
                    index=len(statements.get(fn, [])),
                )
            )
        for fn, sts in statements.items():
            fns[fn].policy = PolicyDocument(statements=sts, raw={"Statement": "synthesised from aws_lambda_permission"})
        inv.lambdas = list(fns.values())


def _sg_rules(rule: dict[str, Any], tf: str) -> list[SgRule]:
    out = []
    for key in ("cidr_blocks", "ipv6_cidr_blocks"):
        for c in rule.get(key) or []:
            out.append(
                SgRule(
                    protocol=str(rule.get("protocol", "-1")),
                    from_port=rule.get("from_port"),
                    to_port=rule.get("to_port"),
                    cidr=str(c),
                    description=rule.get("description"),
                    tf_address=tf,
                )
            )
    for g in rule.get("security_groups") or []:
        out.append(
            SgRule(
                protocol=str(rule.get("protocol", "-1")),
                from_port=rule.get("from_port"),
                to_port=rule.get("to_port"),
                source_sg=str(g),
                tf_address=tf,
            )
        )
    return out


def inventory_from_tf_json(
    doc: dict[str, Any], account_id: str = "123456789012", region: str = "us-east-1"
) -> Inventory:
    mode, resources = load_resources(doc)
    return _Normaliser(resources, mode, account_id, region).run()


def load_tf_json(path: str) -> dict[str, Any]:
    with open(path, encoding="utf-8") as fh:
        return dict(json.load(fh))

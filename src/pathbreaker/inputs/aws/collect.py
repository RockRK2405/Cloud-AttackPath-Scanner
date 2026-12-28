"""Read-only collectors: AWS APIs → :class:`Inventory`.

Every collector catches access-denied and similar errors and records a :class:`Gap`; the
scanner then reports the area as "not assessed" instead of assuming it is safe.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError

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
    PublicAccessBlock,
    Route,
    RouteTable,
    Secret,
    SecurityGroup,
    SgRule,
    Subnet,
    Vpc,
)
from pathbreaker.core.policy import try_parse_policy
from pathbreaker.inputs.aws.guard import AccountGuard

_UNREAD: Any = object()  # sentinel: the read failed, so the value is unknown
DENIED = {
    "AccessDenied",
    "AccessDeniedException",
    "UnauthorizedOperation",
    "AuthorizationError",
    "UnrecognizedClientException",
    "InvalidClientTokenId",
}


def _tags(items: list[dict[str, str]] | None) -> dict[str, str]:
    return {t["Key"]: t["Value"] for t in items or [] if "Key" in t}


def _name_from_arn(arn: str) -> str:
    return arn.rsplit("/", 1)[-1]


class Collector:
    def __init__(self, guard: AccountGuard) -> None:
        self.guard = guard
        self.gaps: list[Gap] = []
        self.timings: dict[str, float] = {}

    def safe(
        self,
        service: str,
        resource: str,
        fn: Callable[[], Any],
        default: Any = None,
        missing_ok: tuple[str, ...] = (),
        missing: Any = None,
    ) -> Any:
        """Call ``fn``. "Does not exist" errors in ``missing_ok`` return ``missing`` (a known
        absence); any other error records a gap and returns ``default`` (unknown)."""
        try:
            return fn()
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            if code in missing_ok:
                return missing
            reason = "access denied" if code in DENIED else f"error {code}"
            self.gaps.append(Gap(service=service, resource=resource, reason=reason))
        except BotoCoreError as e:
            self.gaps.append(Gap(service=service, resource=resource, reason=f"client error {type(e).__name__}"))
        return default

    def run(self) -> Inventory:
        inv = Inventory(source="aws", account_id=self.guard.account_id, region=self.guard.region)
        for name, fn in (
            ("iam", self.iam),
            ("ec2", self.ec2),
            ("s3", self.s3),
            ("lambda", self.lambdas),
            ("secretsmanager", self.secrets),
        ):
            t = time.perf_counter()
            fn(inv)
            self.timings[name] = round(time.perf_counter() - t, 3)
        inv.gaps = self.gaps
        return inv

    # ---- IAM ------------------------------------------------------------------------------
    def iam(self, inv: Inventory) -> None:
        iam = self.guard.client("iam")
        filt = ["User", "Role", "Group", "LocalManagedPolicy"]
        details: dict[str, list[Any]] = {
            "UserDetailList": [],
            "RoleDetailList": [],
            "GroupDetailList": [],
            "Policies": [],
        }

        def fetch() -> None:
            for page in iam.get_paginator("get_account_authorization_details").paginate(Filter=filt):
                for k in details:
                    details[k].extend(page.get(k, []))

        if self.safe("iam", "account authorization details", fetch, default=False) is False:
            return
        managed: dict[str, ManagedPolicy] = {}
        for p in details["Policies"]:
            default = next((v for v in p.get("PolicyVersionList", []) if v.get("IsDefaultVersion")), None)
            managed[p["Arn"]] = ManagedPolicy(
                arn=p["Arn"],
                name=p.get("PolicyName") or _name_from_arn(p["Arn"]),  # optional in the API schema
                document=try_parse_policy(default["Document"]) if default else None,
            )
        inv.managed_policies = list(managed.values())

        def attached(items: list[dict[str, str]]) -> list[AttachedPolicy]:
            out = []
            for a in items or []:
                arn = a["PolicyArn"]
                mp = managed.get(arn)
                out.append(
                    AttachedPolicy(
                        name=a.get("PolicyName") or _name_from_arn(arn),
                        arn=arn,
                        kind="aws_managed" if ":aws:policy/" in arn else "managed",
                        document=mp.document if mp else None,
                    )
                )
            return out

        def inline(items: list[dict[str, Any]]) -> list[AttachedPolicy]:
            return [
                AttachedPolicy(name=p["PolicyName"], kind="inline", document=try_parse_policy(p["PolicyDocument"]))
                for p in items or []
            ]

        def boundary(item: dict[str, Any]) -> AttachedPolicy | None:
            pb = item.get("PermissionsBoundary")
            if not pb:
                return None
            arn = pb["PermissionsBoundaryArn"]
            mp = managed.get(arn)
            return AttachedPolicy(
                name=arn.rsplit("/", 1)[-1],
                arn=arn,
                kind="aws_managed" if ":aws:policy/" in arn else "managed",
                document=mp.document if mp else None,
            )

        for u in details["UserDetailList"]:
            inv.users.append(
                IamUser(
                    name=u["UserName"],
                    arn=u["Arn"],
                    group_names=u.get("GroupList", []),
                    policies=inline(u.get("UserPolicyList", [])) + attached(u.get("AttachedManagedPolicies", [])),
                    boundary=boundary(u),
                    tags=_tags(u.get("Tags")),
                )
            )
        profiles: dict[str, InstanceProfile] = {}
        for r in details["RoleDetailList"]:
            inv.roles.append(
                IamRole(
                    name=r["RoleName"],
                    arn=r["Arn"],
                    trust_policy=try_parse_policy(r.get("AssumeRolePolicyDocument")),
                    policies=inline(r.get("RolePolicyList", [])) + attached(r.get("AttachedManagedPolicies", [])),
                    boundary=boundary(r),
                    tags=_tags(r.get("Tags")),
                )
            )
            for ip in r.get("InstanceProfileList", []):
                prof = profiles.setdefault(
                    ip["InstanceProfileName"], InstanceProfile(name=ip["InstanceProfileName"], arn=ip["Arn"])
                )
                if r["RoleName"] not in prof.role_names:
                    prof.role_names.append(r["RoleName"])
        inv.instance_profiles = list(profiles.values())
        for g in details["GroupDetailList"]:
            inv.groups.append(
                IamGroup(
                    name=g["GroupName"],
                    arn=g["Arn"],
                    policies=inline(g.get("GroupPolicyList", [])) + attached(g.get("AttachedManagedPolicies", [])),
                    members=[u.name for u in inv.users if g["GroupName"] in u.group_names],
                )
            )

    # ---- EC2 / VPC -------------------------------------------------------------------------
    def ec2(self, inv: Inventory) -> None:
        ec2 = self.guard.client("ec2")

        def pages(op: str, key: str) -> list[Any]:
            return list(self.safe("ec2", op, lambda: ec2.paginate(op, key), default=[]))

        for v in pages("describe_vpcs", "Vpcs"):
            inv.vpcs.append(Vpc(id=v["VpcId"], name=_tags(v.get("Tags")).get("Name"), cidr=v.get("CidrBlock")))
        for s in pages("describe_subnets", "Subnets"):
            inv.subnets.append(
                Subnet(
                    id=s["SubnetId"],
                    name=_tags(s.get("Tags")).get("Name"),
                    vpc_id=s["VpcId"],
                    map_public_ip_on_launch=bool(s.get("MapPublicIpOnLaunch")),
                )
            )
        for g in pages("describe_internet_gateways", "InternetGateways"):
            for a in g.get("Attachments", []):
                inv.internet_gateways.append(InternetGateway(id=g["InternetGatewayId"], vpc_id=a.get("VpcId")))
        for rt in pages("describe_route_tables", "RouteTables"):
            routes = []
            for r in rt.get("Routes", []):
                dest = r.get("DestinationCidrBlock") or r.get("DestinationIpv6CidrBlock") or "?"
                gw = r.get("GatewayId")
                if r.get("State") == "blackhole":
                    continue
                if gw == "local":
                    routes.append(Route(destination=dest, target="local", target_kind="local"))
                elif gw and gw.startswith("igw-"):
                    routes.append(Route(destination=dest, target=gw, target_kind="igw"))
                elif r.get("NatGatewayId"):
                    routes.append(Route(destination=dest, target=r["NatGatewayId"], target_kind="nat"))
                else:
                    routes.append(
                        Route(destination=dest, target=str(gw or r.get("TransitGatewayId") or "?"), target_kind="other")
                    )
            assoc = rt.get("Associations", [])
            inv.route_tables.append(
                RouteTable(
                    id=rt["RouteTableId"],
                    name=_tags(rt.get("Tags")).get("Name"),
                    vpc_id=rt["VpcId"],
                    routes=routes,
                    subnet_ids=[a["SubnetId"] for a in assoc if a.get("SubnetId")],
                    is_main=any(a.get("Main") for a in assoc),
                )
            )
        for n in pages("describe_network_acls", "NetworkAcls"):
            inv.network_acls.append(
                NetworkAcl(
                    id=n["NetworkAclId"],
                    vpc_id=n["VpcId"],
                    is_default=bool(n.get("IsDefault")),
                    subnet_ids=[a["SubnetId"] for a in n.get("Associations", [])],
                    entries=[
                        NaclEntry(
                            rule_no=e["RuleNumber"],
                            egress=e["Egress"],
                            protocol=str(e["Protocol"]),
                            from_port=(e.get("PortRange") or {}).get("From"),
                            to_port=(e.get("PortRange") or {}).get("To"),
                            cidr=e.get("CidrBlock") or e.get("Ipv6CidrBlock") or "0.0.0.0/0",
                            action="deny" if e["RuleAction"] == "deny" else "allow",
                        )
                        for e in n.get("Entries", [])
                    ],
                )
            )
        for g in pages("describe_security_groups", "SecurityGroups"):
            rules = []
            for p in g.get("IpPermissions", []):
                base = {
                    "protocol": str(p.get("IpProtocol", "-1")),
                    "from_port": p.get("FromPort"),
                    "to_port": p.get("ToPort"),
                }
                for r in p.get("IpRanges", []):
                    rules.append(SgRule(cidr=r["CidrIp"], description=r.get("Description"), **base))
                for r in p.get("Ipv6Ranges", []):
                    rules.append(SgRule(cidr=r["CidrIpv6"], description=r.get("Description"), **base))
                for r in p.get("UserIdGroupPairs", []):
                    rules.append(SgRule(source_sg=r.get("GroupId"), **base))
            inv.security_groups.append(
                SecurityGroup(id=g["GroupId"], name=g["GroupName"], vpc_id=g.get("VpcId"), ingress=rules)
            )
        for res in pages("describe_instances", "Reservations"):
            for i in res.get("Instances", []):
                prof = (i.get("IamInstanceProfile") or {}).get("Arn")
                # Groups and public IPs live on the network interfaces; an instance with several
                # ENIs is reachable through any of them.
                enis = i.get("NetworkInterfaces", [])
                sg_ids = list(
                    dict.fromkeys(
                        [s["GroupId"] for s in i.get("SecurityGroups", [])]
                        + [g["GroupId"] for n in enis for g in n.get("Groups", [])]
                    )
                )
                public = bool(i.get("PublicIpAddress")) or any(
                    (n.get("Association") or {}).get("PublicIp") for n in enis
                )
                inv.instances.append(
                    Instance(
                        id=i["InstanceId"],
                        name=_tags(i.get("Tags")).get("Name") or i["InstanceId"],
                        subnet_id=i.get("SubnetId"),
                        vpc_id=i.get("VpcId"),
                        security_group_ids=sg_ids,
                        public_ip=public,
                        instance_profile=prof.rsplit("/", 1)[-1] if prof else None,
                        state=(i.get("State") or {}).get("Name", "running"),
                        tags=_tags(i.get("Tags")),
                    )
                )

    # ---- S3 ------------------------------------------------------------------------------------
    def s3(self, inv: Inventory) -> None:
        s3 = self.guard.client("s3")
        ctl = self.guard.client("s3control")
        acct_pab = self.safe(
            "s3",
            "account public access block",
            lambda: ctl.get_public_access_block(AccountId=inv.account_id)["PublicAccessBlockConfiguration"],
            default=None,
            missing_ok=("NoSuchPublicAccessBlockConfiguration",),
        )
        # A missing configuration is a known "off"; an error leaves it unknown.
        denied = any(g.resource == "account public access block" for g in self.gaps)
        inv.account_public_access_block_known = not denied
        if acct_pab:
            inv.account_public_access_block = _pab(acct_pab)
        buckets = self.safe("s3", "bucket list", lambda: s3.list_buckets().get("Buckets", []), default=[])
        for b in buckets:
            inv.buckets.append(self._bucket(s3, b["Name"]))

    # ---- Lambda --------------------------------------------------------------------------------
    def lambdas(self, inv: Inventory) -> None:
        lam = self.guard.client("lambda")
        fns = self.safe("lambda", "function list", lambda: lam.paginate("list_functions", "Functions"), default=[])
        for f in fns:
            inv.lambdas.append(self._function(lam, f))

    # ---- Secrets Manager -------------------------------------------------------------------------
    def secrets(self, inv: Inventory) -> None:
        sm = self.guard.client("secretsmanager")
        items = self.safe(
            "secretsmanager", "secret list", lambda: sm.paginate("list_secrets", "SecretList"), default=[]
        )
        for s in items:
            inv.secrets.append(self._secret(sm, s))

    def _bucket(self, s3: Any, name: str) -> Bucket:
        bucket = Bucket(name=name, arn=f"arn:aws:s3:::{name}")
        pol = self.safe(
            "s3",
            name,
            lambda: s3.get_bucket_policy(Bucket=name)["Policy"],
            default=None,
            missing_ok=("NoSuchBucketPolicy",),
            missing="",
        )
        if pol is None:
            bucket.policy_unknown = True
        elif pol:
            bucket.policy = try_parse_policy(pol)
        pab = self.safe(
            "s3",
            name,
            lambda: s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"],
            default=_UNREAD,
            missing_ok=("NoSuchPublicAccessBlockConfiguration",),
        )
        if pab is _UNREAD:
            bucket.public_access_block_unknown = True
        elif pab:
            bucket.public_access_block = _pab(pab)
        acl = self.safe("s3", name, lambda: s3.get_bucket_acl(Bucket=name), default=_UNREAD)
        own = self.safe(
            "s3",
            name,
            lambda: s3.get_bucket_ownership_controls(Bucket=name),
            default=None,
            missing_ok=("OwnershipControlsNotFoundError",),
        )
        enforced = bool(own) and any(
            r.get("ObjectOwnership") == "BucketOwnerEnforced" for r in own["OwnershipControls"]["Rules"]
        )
        if acl is _UNREAD:
            bucket.acl_public_read = False if enforced else None  # unknown, unless ACLs are disabled
        else:
            bucket.acl_public_read = not enforced and any(
                "AllUsers" in (g.get("Grantee") or {}).get("URI", "")
                and g.get("Permission") in ("READ", "FULL_CONTROL")
                for g in acl.get("Grants", [])
            )
        tags = self.safe(
            "s3",
            name,
            lambda: s3.get_bucket_tagging(Bucket=name).get("TagSet", []),
            default=[],
            missing_ok=("NoSuchTagSet",),
        )
        bucket.tags = _tags(tags)
        return bucket

    def _function(self, lam: Any, f: dict[str, Any]) -> LambdaFunction:
        name = f["FunctionName"]
        fn = LambdaFunction(name=name, arn=f["FunctionArn"], role_arn=f.get("Role"))
        pol = self.safe(
            "lambda",
            name,
            lambda: lam.get_policy(FunctionName=name)["Policy"],
            default=None,
            missing_ok=("ResourceNotFoundException",),
            missing="",
        )
        if pol is None:
            fn.policy_unknown = True
        elif pol:
            fn.policy = try_parse_policy(pol)
        url = self.safe(
            "lambda",
            name,
            lambda: lam.get_function_url_config(FunctionName=name),
            default=None,
            missing_ok=("ResourceNotFoundException",),
            missing={},
        )
        if url is None:
            fn.url_unknown = True
        elif url:
            fn.url_auth_type = url.get("AuthType")
        tags = self.safe("lambda", name, lambda: lam.list_tags(Resource=f["FunctionArn"]).get("Tags", {}), default={})
        fn.tags = dict(tags or {})
        return fn

    def _secret(self, sm: Any, s: dict[str, Any]) -> Secret:
        sec = Secret(name=s["Name"], arn=s["ARN"], kms_key_id=s.get("KmsKeyId"), tags=_tags(s.get("Tags")))
        pol = self.safe(
            "secretsmanager",
            s["Name"],
            lambda: sm.get_resource_policy(SecretId=s["ARN"]).get("ResourcePolicy") or "",
            default=None,
        )
        if pol is None:
            sec.policy_unknown = True
        elif pol:
            sec.policy = try_parse_policy(pol)
        return sec


def _pab(c: dict[str, Any]) -> PublicAccessBlock:
    return PublicAccessBlock(
        block_public_acls=c.get("BlockPublicAcls"),
        ignore_public_acls=c.get("IgnorePublicAcls"),
        block_public_policy=c.get("BlockPublicPolicy"),
        restrict_public_buckets=c.get("RestrictPublicBuckets"),
    )


def collect(guard: AccountGuard) -> tuple[Inventory, dict[str, float]]:
    c = Collector(guard)
    inv = c.run()
    return inv, c.timings


def dump_inventory(inv: Inventory) -> str:
    return json.dumps(inv.model_dump(mode="json"), indent=1)

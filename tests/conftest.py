"""Small builders so tests can describe an account in a few lines."""

from __future__ import annotations

from typing import Any

import pytest

from pathbreaker.core.model import (
    AttachedPolicy,
    Bucket,
    IamGroup,
    IamRole,
    IamUser,
    Instance,
    InstanceProfile,
    InternetGateway,
    Inventory,
    LambdaFunction,
    NaclEntry,
    NetworkAcl,
    PolicyDocument,
    PublicAccessBlock,
    Route,
    RouteTable,
    Secret,
    SecurityGroup,
    SgRule,
    Subnet,
    Vpc,
)
from pathbreaker.core.policy import parse_policy

ACCT = "123456789012"


def doc(*statements: dict[str, Any]) -> PolicyDocument:
    return parse_policy({"Version": "2012-10-17", "Statement": list(statements)})


def allow(action: str | list[str], resource: str | list[str] = "*", **extra: Any) -> dict[str, Any]:
    return {"Effect": "Allow", "Action": action, "Resource": resource, **extra}


def deny(action: str | list[str], resource: str | list[str] = "*", **extra: Any) -> dict[str, Any]:
    return {"Effect": "Deny", "Action": action, "Resource": resource, **extra}


def inline(name: str, *statements: dict[str, Any]) -> AttachedPolicy:
    return AttachedPolicy(name=name, kind="inline", document=doc(*statements))


def user(
    name: str, *policies: AttachedPolicy, groups: list[str] | None = None, boundary: AttachedPolicy | None = None
) -> IamUser:
    return IamUser(
        name=name,
        arn=f"arn:aws:iam::{ACCT}:user/{name}",
        policies=list(policies),
        group_names=groups or [],
        boundary=boundary,
    )


def trust_service(service: str) -> PolicyDocument:
    return doc({"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"})


def trust_arn(arn: str, **extra: Any) -> PolicyDocument:
    return doc({"Effect": "Allow", "Principal": {"AWS": arn}, "Action": "sts:AssumeRole", **extra})


def role(
    name: str, *policies: AttachedPolicy, trust: PolicyDocument | None = None, boundary: AttachedPolicy | None = None
) -> IamRole:
    return IamRole(
        name=name,
        arn=f"arn:aws:iam::{ACCT}:role/{name}",
        policies=list(policies),
        trust_policy=trust if trust is not None else trust_service("ec2.amazonaws.com"),
        boundary=boundary,
    )


def group(name: str, *policies: AttachedPolicy, members: list[str] | None = None) -> IamGroup:
    return IamGroup(name=name, arn=f"arn:aws:iam::{ACCT}:group/{name}", policies=list(policies), members=members or [])


ADMIN = AttachedPolicy(
    name="AdministratorAccess", arn="arn:aws:iam::aws:policy/AdministratorAccess", kind="aws_managed"
)


def bucket(
    name: str,
    classification: str = "restricted",
    policy: PolicyDocument | None = None,
    pab: PublicAccessBlock | None = None,
) -> Bucket:
    return Bucket(
        name=name,
        arn=f"arn:aws:s3:::{name}",
        tags={"DataClassification": classification},
        policy=policy,
        public_access_block=pab,
    )


def secret(name: str, **kw: Any) -> Secret:
    return Secret(name=name, arn=f"arn:aws:secretsmanager:us-east-1:{ACCT}:secret:{name}-AbCdEf", **kw)


def lam(name: str, role_name: str, url: str | None = None, policy: PolicyDocument | None = None) -> LambdaFunction:
    return LambdaFunction(
        name=name,
        arn=f"arn:aws:lambda:us-east-1:{ACCT}:function:{name}",
        role_arn=f"arn:aws:iam::{ACCT}:role/{role_name}",
        url_auth_type=url,
        policy=policy,
    )


PUBLIC_URL_POLICY = doc(
    {
        "Effect": "Allow",
        "Principal": "*",
        "Action": "lambda:InvokeFunctionUrl",
        "Resource": f"arn:aws:lambda:us-east-1:{ACCT}:function:fn",
        "Condition": {"StringEquals": {"lambda:FunctionUrlAuthType": "NONE"}},
    }
)


def inventory(**kw: Any) -> Inventory:
    base: dict[str, Any] = {
        "source": "fixture",
        "account_id": ACCT,
        "implicit_vpc_defaults": True,
        "account_public_access_block_known": True,
    }
    base.update(kw)
    return Inventory(**base)


def network(
    public_ip: bool | None = True,
    route: bool = True,
    sg_cidr: str | None = "0.0.0.0/0",
    port: int = 443,
    nacl: list[NaclEntry] | None = None,
    profile: str | None = "web-profile",
    role_name: str = "web-role",
) -> dict[str, Any]:
    """Pieces of an inventory with one instance; tweak one factor per test."""
    rules = [SgRule(protocol="tcp", from_port=port, to_port=port, cidr=sg_cidr)] if sg_cidr else []
    rts = [
        RouteTable(
            id="rtb-1",
            name="public-rt",
            vpc_id="vpc-1",
            subnet_ids=["subnet-1"],
            routes=[Route(destination="10.0.0.0/16", target="local", target_kind="local")]
            + ([Route(destination="0.0.0.0/0", target="igw-1", target_kind="igw")] if route else []),
        )
    ]
    nacls = [NetworkAcl(id="acl-1", vpc_id="vpc-1", subnet_ids=["subnet-1"], entries=nacl)] if nacl is not None else []
    return {
        "vpcs": [Vpc(id="vpc-1", name="vpc")],
        "subnets": [Subnet(id="subnet-1", name="public", vpc_id="vpc-1")],
        "internet_gateways": [InternetGateway(id="igw-1", vpc_id="vpc-1")],
        "route_tables": rts,
        "network_acls": nacls,
        "security_groups": [SecurityGroup(id="sg-1", name="web-sg", vpc_id="vpc-1", ingress=rules)],
        "instances": [
            Instance(
                id="i-1",
                name="web",
                subnet_id="subnet-1",
                vpc_id="vpc-1",
                security_group_ids=["sg-1"],
                public_ip=public_ip,
                instance_profile=profile,
            )
        ],
        "instance_profiles": [
            InstanceProfile(
                name="web-profile", arn=f"arn:aws:iam::{ACCT}:instance-profile/web-profile", role_names=[role_name]
            )
        ],
    }


def nacl_entry(
    rule_no: int,
    action: str,
    cidr: str = "0.0.0.0/0",
    egress: bool = False,
    proto: str = "-1",
    ports: tuple[int, int] | None = None,
) -> NaclEntry:
    lo, hi = ports or (0, 0)
    return NaclEntry(
        rule_no=rule_no,
        egress=egress,
        protocol=proto,
        from_port=lo if ports else None,
        to_port=hi if ports else None,
        cidr=cidr,
        action=action,
    )  # type: ignore[arg-type]


@pytest.fixture
def acct() -> str:
    return ACCT

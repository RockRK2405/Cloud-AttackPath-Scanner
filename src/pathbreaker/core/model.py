"""Shared resource model.

Both inputs (live AWS through boto3, Terraform plan/state JSON) are normalised into an
:class:`Inventory`. ``None`` always means *unknown*, never *absent and therefore safe*; where
"absent" and "unknown" must be told apart there is an explicit ``*_known`` flag.

This module (like everything in ``pathbreaker.core``) must not import boto3 or Terraform code.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class Tri(StrEnum):
    """Three-valued logic used everywhere a fact may not be decidable statically."""

    YES = "yes"
    NO = "no"
    MAYBE = "maybe"

    def __and__(self, other: object) -> Tri:
        if not isinstance(other, Tri):
            return NotImplemented
        if Tri.NO in (self, other):
            return Tri.NO
        if Tri.MAYBE in (self, other):
            return Tri.MAYBE
        return Tri.YES

    def __or__(self, other: object) -> Tri:
        if not isinstance(other, Tri):
            return NotImplemented
        if Tri.YES in (self, other):
            return Tri.YES
        if Tri.MAYBE in (self, other):
            return Tri.MAYBE
        return Tri.NO

    def __invert__(self) -> Tri:
        return {Tri.YES: Tri.NO, Tri.NO: Tri.YES, Tri.MAYBE: Tri.MAYBE}[self]

    @staticmethod
    def of(value: bool | None) -> Tri:
        if value is None:
            return Tri.MAYBE
        return Tri.YES if value else Tri.NO


class Confidence(StrEnum):
    CONFIRMED = "confirmed"
    POSSIBLE = "possible"

    @staticmethod
    def from_tri(t: Tri) -> Confidence:
        if t is Tri.NO:
            raise ValueError("an edge with Tri.NO must not be created")
        return Confidence.CONFIRMED if t is Tri.YES else Confidence.POSSIBLE


class Sensitivity(StrEnum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"


SENSITIVE = {Sensitivity.CONFIDENTIAL, Sensitivity.RESTRICTED}
SENSITIVITY_TAG = "DataClassification"


def sensitivity_from_tags(tags: dict[str, str], default: Sensitivity) -> Sensitivity:
    """Read the ``DataClassification`` tag (case-insensitive key and value)."""
    for key, value in tags.items():
        if key.lower() == SENSITIVITY_TAG.lower():
            try:
                return Sensitivity(value.strip().lower())
            except ValueError:
                return default
    return default


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


# --------------------------------------------------------------------------------------------
# IAM policies
# --------------------------------------------------------------------------------------------


class Statement(_Model):
    sid: str | None = None
    effect: Literal["Allow", "Deny"]
    actions: list[str] | None = None
    not_actions: list[str] | None = None
    resources: list[str] | None = None
    not_resources: list[str] | None = None
    # {"AWS": [...], "Service": [...], "Federated": [...], "*": ["*"]}
    principals: dict[str, list[str]] | None = None
    not_principals: dict[str, list[str]] | None = None
    # {"StringEquals": {"aws:PrincipalAccount": ["123"]}}
    conditions: dict[str, dict[str, list[str]]] = Field(default_factory=dict)
    index: int = 0


class PolicyDocument(_Model):
    statements: list[Statement]
    raw: dict[str, Any] = Field(default_factory=dict)


class AttachedPolicy(_Model):
    """A policy attached to a principal. ``document is None`` means its content is unknown."""

    name: str
    arn: str | None = None
    kind: Literal["inline", "managed", "aws_managed", "group_inline", "group_managed"]
    document: PolicyDocument | None = None
    via_group: str | None = None


class ManagedPolicy(_Model):
    arn: str
    name: str
    document: PolicyDocument | None = None
    aws_managed: bool = False
    tf_address: str | None = None


class IamUser(_Model):
    name: str
    arn: str
    policies: list[AttachedPolicy] = Field(default_factory=list)
    group_names: list[str] = Field(default_factory=list)
    boundary: AttachedPolicy | None = None
    boundary_unknown: bool = False
    tags: dict[str, str] = Field(default_factory=dict)
    tf_address: str | None = None


class IamRole(_Model):
    name: str
    arn: str
    policies: list[AttachedPolicy] = Field(default_factory=list)
    trust_policy: PolicyDocument | None = None  # None = unknown
    # Principals referenced by an unknown (not yet computed) trust policy in a Terraform plan.
    trust_policy_refs: list[str] = Field(default_factory=list)
    boundary: AttachedPolicy | None = None
    boundary_unknown: bool = False
    tags: dict[str, str] = Field(default_factory=dict)
    tf_address: str | None = None


class IamGroup(_Model):
    name: str
    arn: str
    policies: list[AttachedPolicy] = Field(default_factory=list)
    members: list[str] = Field(default_factory=list)
    tf_address: str | None = None


class InstanceProfile(_Model):
    name: str
    arn: str
    role_names: list[str] = Field(default_factory=list)
    role_unknown: bool = False


# --------------------------------------------------------------------------------------------
# Network
# --------------------------------------------------------------------------------------------


class SgRule(_Model):
    protocol: str  # "-1", "tcp", "udp", "icmp", ...
    from_port: int | None = None
    to_port: int | None = None
    cidr: str | None = None  # IPv4 or IPv6 CIDR
    source_sg: str | None = None
    description: str | None = None
    tf_address: str | None = None


class SecurityGroup(_Model):
    id: str
    name: str
    vpc_id: str | None = None
    ingress: list[SgRule] = Field(default_factory=list)
    ingress_unknown: bool = False
    tf_address: str | None = None


class Route(_Model):
    destination: str  # CIDR or prefix list
    target: str  # "local", "igw-...", "tf:aws_internet_gateway.x", "nat-...", "unknown"
    target_kind: Literal["local", "igw", "nat", "other", "unknown"]


class RouteTable(_Model):
    id: str
    name: str | None = None
    vpc_id: str | None = None
    routes: list[Route] = Field(default_factory=list)
    subnet_ids: list[str] = Field(default_factory=list)
    is_main: bool = False
    tf_address: str | None = None


class NaclEntry(_Model):
    rule_no: int
    egress: bool
    protocol: str  # "-1", "tcp", "udp", "icmp"
    from_port: int | None = None
    to_port: int | None = None
    cidr: str
    action: Literal["allow", "deny"]


class NetworkAcl(_Model):
    id: str
    vpc_id: str | None = None
    subnet_ids: list[str] = Field(default_factory=list)
    entries: list[NaclEntry] = Field(default_factory=list)
    is_default: bool = False


class Vpc(_Model):
    id: str
    name: str | None = None
    cidr: str | None = None


class Subnet(_Model):
    id: str
    name: str | None = None
    vpc_id: str | None = None
    map_public_ip_on_launch: bool | None = False


class InternetGateway(_Model):
    id: str
    vpc_id: str | None = None


class Instance(_Model):
    id: str
    name: str
    subnet_id: str | None = None
    vpc_id: str | None = None
    security_group_ids: list[str] = Field(default_factory=list)
    security_groups_unknown: bool = False
    public_ip: bool | None = None
    instance_profile: str | None = None  # instance profile name
    instance_profile_unknown: bool = False
    state: str = "running"
    tags: dict[str, str] = Field(default_factory=dict)
    tf_address: str | None = None


# --------------------------------------------------------------------------------------------
# Data and compute
# --------------------------------------------------------------------------------------------


class PublicAccessBlock(_Model):
    block_public_acls: bool | None = None
    ignore_public_acls: bool | None = None
    block_public_policy: bool | None = None
    restrict_public_buckets: bool | None = None
    tf_address: str | None = None


class Bucket(_Model):
    name: str
    arn: str
    policy: PolicyDocument | None = None
    policy_unknown: bool = False
    policy_refs: list[str] = Field(default_factory=list)
    public_access_block: PublicAccessBlock | None = None  # None = not configured
    public_access_block_unknown: bool = False
    acl_public_read: bool | None = False
    tags: dict[str, str] = Field(default_factory=dict)
    tf_address: str | None = None

    @property
    def sensitivity(self) -> Sensitivity:
        return sensitivity_from_tags(self.tags, Sensitivity.INTERNAL)


class Secret(_Model):
    name: str
    arn: str
    policy: PolicyDocument | None = None
    policy_unknown: bool = False
    policy_refs: list[str] = Field(default_factory=list)
    kms_key_id: str | None = None
    tags: dict[str, str] = Field(default_factory=dict)
    tf_address: str | None = None

    @property
    def sensitivity(self) -> Sensitivity:
        return sensitivity_from_tags(self.tags, Sensitivity.CONFIDENTIAL)


class LambdaFunction(_Model):
    name: str
    arn: str
    role_arn: str | None = None
    role_unknown: bool = False
    url_auth_type: str | None = None  # None = no function URL
    url_unknown: bool = False
    url_tf_address: str | None = None
    policy: PolicyDocument | None = None
    policy_unknown: bool = False
    policy_refs: list[str] = Field(default_factory=list)
    tags: dict[str, str] = Field(default_factory=dict)
    tf_address: str | None = None


class Gap(_Model):
    """Something that could not be assessed. Reported as "not assessed", never as safe."""

    service: str
    resource: str | None = None
    reason: str


class Inventory(_Model):
    source: Literal["aws", "terraform-plan", "terraform-state", "fixture"]
    account_id: str
    region: str = "us-east-1"
    users: list[IamUser] = Field(default_factory=list)
    roles: list[IamRole] = Field(default_factory=list)
    groups: list[IamGroup] = Field(default_factory=list)
    managed_policies: list[ManagedPolicy] = Field(default_factory=list)
    instance_profiles: list[InstanceProfile] = Field(default_factory=list)
    vpcs: list[Vpc] = Field(default_factory=list)
    subnets: list[Subnet] = Field(default_factory=list)
    route_tables: list[RouteTable] = Field(default_factory=list)
    network_acls: list[NetworkAcl] = Field(default_factory=list)
    internet_gateways: list[InternetGateway] = Field(default_factory=list)
    security_groups: list[SecurityGroup] = Field(default_factory=list)
    instances: list[Instance] = Field(default_factory=list)
    buckets: list[Bucket] = Field(default_factory=list)
    secrets: list[Secret] = Field(default_factory=list)
    lambdas: list[LambdaFunction] = Field(default_factory=list)
    account_public_access_block: PublicAccessBlock | None = None
    account_public_access_block_known: bool = False
    # Terraform plans describe only what is in the configuration. Implicit AWS defaults (main
    # route table with only a local route, default NACL allowing all) are assumed for VPCs that
    # the plan creates, because AWS creates exactly those defaults with a new VPC.
    implicit_vpc_defaults: bool = False
    gaps: list[Gap] = Field(default_factory=list)

    # ---- lookups -------------------------------------------------------------------------
    def user(self, name: str) -> IamUser | None:
        return next((u for u in self.users if u.name == name), None)

    def role(self, name: str) -> IamRole | None:
        return next((r for r in self.roles if r.name == name), None)

    def role_by_arn(self, arn: str) -> IamRole | None:
        return next((r for r in self.roles if r.arn == arn), None)

    def group(self, name: str) -> IamGroup | None:
        return next((g for g in self.groups if g.name == name), None)

    def instance_profile(self, name: str) -> InstanceProfile | None:
        return next((p for p in self.instance_profiles if p.name == name), None)

    def subnet(self, sid: str | None) -> Subnet | None:
        return next((s for s in self.subnets if s.id == sid), None)

    def security_group(self, gid: str) -> SecurityGroup | None:
        return next((g for g in self.security_groups if g.id == gid), None)

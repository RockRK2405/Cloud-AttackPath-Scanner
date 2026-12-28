"""Live collectors against in-process moto (no network, no real AWS)."""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from pathbreaker.core.analysis import analyse
from pathbreaker.inputs.aws.collect import Collector, collect
from pathbreaker.inputs.aws.guard import AccountGuard, GuardError, ReadOnlyClient, WriteBlocked

ACCT = "123456789012"


@pytest.fixture
def aws(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    for k, v in {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_REGION": "us-east-1",
        "AWS_DEFAULT_REGION": "us-east-1",
        "PATHBREAKER_ALLOWED_ACCOUNTS": ACCT,
    }.items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    with mock_aws():
        yield


def build_lab() -> None:
    """dev01 in miniature: public instance → role → tagged bucket."""
    iam = boto3.client("iam")
    ec2 = boto3.client("ec2")
    s3 = boto3.client("s3")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    }
    iam.create_role(RoleName="web-role", AssumeRolePolicyDocument=json.dumps(trust))
    iam.put_role_policy(
        RoleName="web-role",
        PolicyName="read",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::pb-data/*"}],
            }
        ),
    )
    iam.create_instance_profile(InstanceProfileName="web-profile")
    iam.add_role_to_instance_profile(InstanceProfileName="web-profile", RoleName="web-role")
    vpc = ec2.create_vpc(CidrBlock="10.9.0.0/16")["Vpc"]["VpcId"]
    sn = ec2.create_subnet(VpcId=vpc, CidrBlock="10.9.1.0/24")["Subnet"]["SubnetId"]
    igw = ec2.create_internet_gateway()["InternetGateway"]["InternetGatewayId"]
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    rt = ec2.create_route_table(VpcId=vpc)["RouteTable"]["RouteTableId"]
    ec2.create_route(RouteTableId=rt, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    ec2.associate_route_table(RouteTableId=rt, SubnetId=sn)
    sg = ec2.create_security_group(GroupName="web-sg", Description="web", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=sg,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
    )
    ec2.run_instances(
        ImageId="ami-12c6146b",
        MinCount=1,
        MaxCount=1,
        InstanceType="t3.micro",
        IamInstanceProfile={"Name": "web-profile"},
        NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": sn, "Groups": [sg], "AssociatePublicIpAddress": True}],
        TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": "web"}]}],
    )
    s3.create_bucket(Bucket="pb-data")
    s3.put_bucket_tagging(Bucket="pb-data", Tagging={"TagSet": [{"Key": "DataClassification", "Value": "restricted"}]})


def test_guard_refuses_without_allowlist(aws: None, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PATHBREAKER_ALLOWED_ACCOUNTS", "")
    with pytest.raises(GuardError, match="empty"):
        AccountGuard()


def test_guard_refuses_other_account(aws: None, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PATHBREAKER_ALLOWED_ACCOUNTS", "111111111111")
    with pytest.raises(GuardError, match="not in"):
        AccountGuard()


def test_guard_allows_listed_account(aws: None) -> None:
    assert AccountGuard().account_id == ACCT


def test_read_only_client_blocks_writes(aws: None) -> None:
    c = AccountGuard().client("s3")
    with pytest.raises(WriteBlocked):
        c.create_bucket(Bucket="x")
    with pytest.raises(WriteBlocked):
        c.put_bucket_policy(Bucket="x", Policy="{}")
    with pytest.raises(WriteBlocked):
        c.paginate("delete_objects", "Deleted")
    assert c.list_buckets()["Buckets"] == []


def test_collectors_build_the_path(aws: None) -> None:
    build_lab()
    inv, timings = collect(AccountGuard())
    assert set(timings) == {"iam", "ec2", "s3", "lambda", "secretsmanager"}
    assert inv.gaps == []
    web = inv.instances[0]
    assert web.public_ip is True and web.instance_profile == "web-profile" and web.security_group_ids
    paths = analyse(inv).paths
    assert [p.nodes for p in paths] == [["internet", "ec2:web", "role:web-role", "s3:pb-data", "data:s3:pb-data"]]


def test_managed_policy_without_policy_name_field(monkeypatch: pytest.MonkeyPatch) -> None:
    """PolicyName is optional in GetAccountAuthorizationDetails (moto omits it); use the ARN."""
    for k, v in {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_REGION": "us-east-1",
        "PATHBREAKER_ALLOWED_ACCOUNTS": ACCT,
        "MOTO_IAM_LOAD_MANAGED_POLICIES": "true",
    }.items():
        monkeypatch.setenv(k, v)
    with mock_aws():
        iam = boto3.client("iam")
        doc = {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "iam:CreatePolicyVersion", "Resource": "*"}],
        }
        arn = iam.create_policy(PolicyName="edit-policies", PolicyDocument=json.dumps(doc))["Policy"]["Arn"]
        iam.create_user(UserName="dev")
        iam.attach_user_policy(UserName="dev", PolicyArn=arn)
        iam.create_role(
            RoleName="ops",
            AssumeRolePolicyDocument=json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}
                    ],
                }
            ),
        )
        iam.attach_role_policy(RoleName="ops", PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess")
        inv, _ = collect(AccountGuard())
    assert inv.gaps == []
    assert [p.name for p in inv.managed_policies] == ["edit-policies"]
    user = next(u for u in inv.users if u.name == "dev")
    assert user.policies[0].name == "edit-policies" and user.policies[0].document is not None
    role = next(r for r in inv.roles if r.name == "ops")
    assert role.policies[0].name == "AdministratorAccess" and role.policies[0].kind == "aws_managed"


def test_collectors_paginate(aws: None) -> None:
    iam = boto3.client("iam")
    for i in range(130):  # IAM pages at 100 by default
        iam.create_user(UserName=f"u{i:03d}")
    inv, _ = collect(AccountGuard())
    assert len(inv.users) == 130


def test_access_denied_is_not_assessed_not_safe(aws: None, monkeypatch: pytest.MonkeyPatch) -> None:
    build_lab()
    real = ReadOnlyClient.__getattr__

    def deny_s3(self: ReadOnlyClient, name: str) -> Any:
        if self.service == "s3" and name == "list_buckets":

            def boom(**_: Any) -> Any:
                raise ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "ListBuckets")

            return boom
        return real(self, name)

    monkeypatch.setattr(ReadOnlyClient, "__getattr__", deny_s3)
    c = Collector(AccountGuard())
    inv = c.run()
    assert inv.buckets == []
    assert [(g.service, g.reason) for g in inv.gaps] == [("s3", "access denied")]
    assert analyse(inv).to_dict()["not_assessed"]  # surfaced in the report


def test_unknown_bucket_policy_when_policy_read_denied(aws: None, monkeypatch: pytest.MonkeyPatch) -> None:
    build_lab()
    real = ReadOnlyClient.__getattr__

    def deny_policy(self: ReadOnlyClient, name: str) -> Any:
        if self.service == "s3" and name == "get_bucket_policy":

            def boom(**_: Any) -> Any:
                raise ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "GetBucketPolicy")

            return boom
        return real(self, name)

    monkeypatch.setattr(ReadOnlyClient, "__getattr__", deny_policy)
    inv = Collector(AccountGuard()).run()
    assert inv.buckets[0].policy_unknown is True


def test_unreadable_acl_and_block_are_unknown(aws: None, monkeypatch: pytest.MonkeyPatch) -> None:
    build_lab()
    real = ReadOnlyClient.__getattr__

    def deny(self: ReadOnlyClient, name: str) -> Any:
        if self.service == "s3" and name in ("get_bucket_acl", "get_public_access_block"):

            def boom(**_: Any) -> Any:
                raise ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, name)

            return boom
        return real(self, name)

    monkeypatch.setattr(ReadOnlyClient, "__getattr__", deny)
    b = Collector(AccountGuard()).run().buckets[0]
    assert b.acl_public_read is None and b.public_access_block_unknown is True


def test_permissions_boundary_is_collected_and_applied(aws: None) -> None:
    iam = boto3.client("iam")
    boundary = iam.create_policy(
        PolicyName="s3-only",
        PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}
        ),
    )["Policy"]["Arn"]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    }
    admin = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    for name, pb in (("bounded", boundary), ("unbounded", None)):
        kw = {"PermissionsBoundary": pb} if pb else {}
        iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), **kw)
        iam.put_role_policy(RoleName=name, PolicyName="all", PolicyDocument=json.dumps(admin))
    inv, _ = collect(AccountGuard())
    roles = {r.name: r for r in inv.roles}
    assert roles["bounded"].boundary is not None and roles["bounded"].boundary.document is not None
    assert roles["unbounded"].boundary is None
    found = analyse(inv).to_dict()["findings"]
    admin_findings = {f["resource"] for f in found if f["category"] == "IAM_ADMIN_EQUIVALENT"}
    assert "role:unbounded" in admin_findings and "role:bounded" not in admin_findings

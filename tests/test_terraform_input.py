"""Terraform plan JSON → inventory. Uses the committed scenario plans (no Terraform needed)."""

from __future__ import annotations

from pathlib import Path

from pathbreaker.inputs.terraform import inventory_from_tf_json, load_resources, load_tf_json

ROOT = Path(__file__).resolve().parents[1] / "scenarios"


def inv(name: str):  # type: ignore[no-untyped-def]
    return inventory_from_tf_json(load_tf_json(str(ROOT / name / "plan.json")))


def test_plan_mode_detected_and_references_resolved() -> None:
    i = inv("dev/dev01-public-ec2-to-s3")
    assert i.source == "terraform-plan"
    web = i.instances[0]
    assert web.name == "dev01-web" and web.public_ip is True and web.instance_profile == "dev01-web-profile"
    assert web.subnet_id == "tf:aws_subnet.public"
    assert web.security_group_ids == ["tf:aws_security_group.web"]
    sg = i.security_group("tf:aws_security_group.web")
    assert sg is not None and [r.cidr for r in sg.ingress] == ["0.0.0.0/0"] and not sg.ingress_unknown
    rt = i.route_tables[0]
    assert rt.subnet_ids == ["tf:aws_subnet.public"]
    assert [(r.destination, r.target_kind) for r in rt.routes] == [("0.0.0.0/0", "igw")]


def test_inline_role_policy_attached_through_id_reference() -> None:
    i = inv("dev/dev01-public-ec2-to-s3")
    role = i.role("dev01-web-role")
    assert role is not None and [p.name for p in role.policies] == ["read-customer-data"]
    assert role.policies[0].document is not None


def test_aws_managed_and_customer_managed_attachments() -> None:
    i = inv("dev/dev04-policy-edit")
    role = i.role("dev04-maintenance")
    assert role is not None
    assert [p.arn for p in role.policies] == ["arn:aws:iam::123456789012:policy/dev04-maintenance-policy"]
    assert role.policies[0].document is not None  # resolved from the aws_iam_policy resource
    i2 = inv("dev/dev02-passrole-ec2")
    r2 = i2.role("dev02-admin-role")
    assert r2 is not None and r2.policies[0].kind == "aws_managed"


def test_permissions_boundary_and_nacl() -> None:
    i = inv("dev/safe03-explicit-deny-boundary")
    dev = i.user("safe03-developer")
    assert dev is not None and dev.boundary is not None and dev.boundary.document is not None
    n = inv("dev/safe02-nacl-blocks").network_acls[0]
    assert n.subnet_ids == ["tf:aws_subnet.app"] and len(n.entries) == 3


def test_lambda_url_and_permission() -> None:
    fn = inv("dev/dev05-public-lambda-secret").lambdas[0]
    assert fn.url_auth_type == "NONE" and fn.policy is not None
    assert fn.role_arn == "arn:aws:iam::123456789012:role/dev05-report-role"


def test_bucket_policy_and_public_access_block() -> None:
    b = inv("dev/dev06-public-bucket").buckets[0]
    assert b.policy is not None and b.public_access_block is not None
    assert b.public_access_block.block_public_policy is False
    assert b.sensitivity.value == "confidential"


def test_unknown_policy_built_from_arn_reference_is_a_gap_not_safe() -> None:
    i = inv("heldout/h10-iamv-assume-role-chain")
    starting = i.role("privesc-AssumeRole-starting-role")
    assert starting is not None and starting.trust_policy is None
    assert starting.trust_policy_refs == ["arn:aws:iam::123456789012:user/privesc-AssumeRole-start-user"]
    assert any("known only after apply" in g.reason for g in i.gaps)


def test_unmodelled_types_are_reported(tmp_path: Path) -> None:
    doc = {
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "address": "aws_rds_cluster.db",
                        "mode": "managed",
                        "type": "aws_rds_cluster",
                        "name": "db",
                        "values": {},
                    }
                ]
            }
        },
        "resource_changes": [],
        "configuration": {"root_module": {"resources": []}},
    }
    i = inventory_from_tf_json(doc)
    assert [g.resource for g in i.gaps] == ["aws_rds_cluster.db"]


def test_state_json_is_accepted() -> None:
    doc = {
        "values": {
            "root_module": {
                "resources": [
                    {
                        "address": "aws_iam_user.u",
                        "mode": "managed",
                        "type": "aws_iam_user",
                        "name": "u",
                        "values": {"name": "u", "arn": "arn:aws:iam::123456789012:user/u", "path": "/"},
                    }
                ]
            }
        }
    }
    mode, res = load_resources(doc)
    assert mode == "terraform-state" and res[0].values["name"] == "u"


def _without_instance_sgs(doc: dict) -> dict:  # type: ignore[type-arg]
    """dev01's plan with the instance's security groups removed (as moto's state reports it)."""
    import copy

    d = copy.deepcopy(doc)
    for r in d["planned_values"]["root_module"]["resources"]:
        if r["type"] == "aws_instance":
            r["values"]["vpc_security_group_ids"] = []
            r["values"]["security_groups"] = []
    for rc in d.get("resource_changes", []):
        if rc["type"] == "aws_instance":
            rc["change"]["after"]["vpc_security_group_ids"] = []
            rc["change"]["after_unknown"].pop("vpc_security_group_ids", None)
    for r in d["configuration"]["root_module"]["resources"]:
        if r["type"] == "aws_instance":
            r["expressions"].pop("vpc_security_group_ids", None)
    return d


def test_instance_without_listed_security_groups_is_not_assessed() -> None:
    from pathbreaker.core.analysis import analyse

    doc = load_tf_json(str(ROOT / "dev/dev01-public-ec2-to-s3/plan.json"))
    i = inventory_from_tf_json(_without_instance_sgs(doc))
    web = i.instances[0]
    assert web.security_group_ids == [] and web.security_groups_unknown
    assert any(g.service == "ec2" and "security group" in g.reason for g in i.gaps)
    paths = analyse(i).paths
    assert paths and all(p.confidence == "possible" for p in paths)  # never silently "safe"


def test_instance_with_security_groups_has_no_sg_gap() -> None:
    i = inv("dev/dev01-public-ec2-to-s3")
    assert not i.instances[0].security_groups_unknown
    assert not any(g.service == "ec2" for g in i.gaps)

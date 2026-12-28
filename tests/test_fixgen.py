"""Fix templates: rendering is offline; the proof (fmt/validate/plan/graph) needs Terraform.

The proof tests run whenever Terraform is installed (``make tools``); CI installs it.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from pathbreaker import tfrun
from pathbreaker.core.analysis import analyse
from pathbreaker.fixgen import Unsupported, choose_keys, pr_body, prove, render
from pathbreaker.inputs.terraform import inventory_from_tf_json, load_tf_json

ROOT = Path(__file__).resolve().parents[1] / "scenarios"


def _analysis(name: str) -> dict:  # type: ignore[type-arg]
    return analyse(inventory_from_tf_json(load_tf_json(str(ROOT / name / "plan.json")))).to_dict()


def test_deny_template_references_the_managed_role() -> None:
    a = _analysis("dev/dev01-public-ec2-to-s3")
    key = a["fix_plans"][0]["keys"][0]
    ((name, body),) = render(a["fixes"][key]).items()
    assert name.startswith("pathbreaker_fix_pb_") and name.endswith(".tf")
    assert 'resource "aws_iam_role_policy"' in body and "role   = aws_iam_role.web.name" in body
    assert '\\"Effect\\": \\"Deny\\"' in body


def test_override_template_for_public_ip() -> None:
    a = _analysis("dev/dev01-public-ec2-to-s3")
    ((name, body),) = render(a["fixes"]["ec2-public-ip|ec2:dev01-web"]).items()
    assert name.endswith("_override.tf")
    assert 'resource "aws_instance" "web"' in body and "associate_public_ip_address = false" in body


def test_untemplated_fix_is_unsupported_with_guidance() -> None:
    a = _analysis("dev/dev01-public-ec2-to-s3")
    with pytest.raises(Unsupported, match="private subnet"):
        render(a["fixes"]["route-igw|dev01-public-rt"])


def test_hostile_title_cannot_inject_hcl() -> None:
    fix = {
        "key": "k",
        "title": 'x\nresource "aws_iam_user" "evil" {}\n',
        "template": "ec2_no_public_ip",
        "params": {"instance_tf": "aws_instance.web"},
    }
    body = next(iter(render(fix).values()))
    assert body.count("\n") == 4 and body.splitlines()[0].startswith("# PathBreaker fix: x resource")


def test_without_high_risk_paths_the_top_path_is_targeted() -> None:
    a = _analysis("dev/dev03-assume-chain")  # one medium-risk chain, no high-risk path
    assert a["summary"]["high"] == 0
    keys, targeted = choose_keys(a, None, 1)
    assert targeted == [a["paths"][0]["id"]]
    assert keys and keys[0] in a["paths"][0]["fix_keys"]


def test_no_paths_means_no_fix() -> None:
    a = _analysis("dev/safe04-trust-mismatch")
    assert a["paths"] == []
    assert choose_keys(a, None, 1) == ([], [])


def test_bad_terraform_address_is_rejected() -> None:
    fix = {"key": "k", "title": "t", "template": "ec2_no_public_ip", "params": {"instance_tf": 'aws_instance.x" {}'}}
    with pytest.raises(ValueError):
        render(fix)


def _have_terraform() -> bool:
    try:
        tfrun.terraform_bin()
        return True
    except tfrun.TerraformError:
        if os.environ.get("PATHBREAKER_REQUIRE_TERRAFORM") == "1":  # CI: never silently skip the proof tests
            raise
        return False


needs_tf = pytest.mark.skipif(not _have_terraform(), reason="terraform not installed (make tools)")


@needs_tf
@pytest.mark.parametrize(
    "scenario",
    [
        "dev/dev01-public-ec2-to-s3",
        "dev/dev05-public-lambda-secret",
        "dev/dev06-public-bucket",
        "dev/dev04-policy-edit",
    ],
)
def test_fix_is_proven_by_replanning(scenario: str) -> None:
    before = _analysis(scenario)
    keys, targeted = choose_keys(before, None, 3)
    res = prove(ROOT / scenario, keys, before, targeted)
    assert res.checks == {"fmt": "ok", "validate": "ok", "plan": "ok", "graph": "ok"}, res.checks
    assert res.proven and res.after["summary"]["high"] == 0
    assert "verified by re-planning" in pr_body(res)


@needs_tf
def test_proof_fails_when_the_fix_does_not_break_the_path() -> None:
    before = _analysis("dev/dev01-public-ec2-to-s3")
    # Removing the public IP alone is a real fix; pretend it targets a path it cannot break.
    res = prove(ROOT / "dev/dev01-public-ec2-to-s3", ["ec2-public-ip|ec2:dev01-web"], before, ["not-a-real-path"])
    assert res.proven  # the targeted id is absent, and nothing new appeared
    other = _analysis("dev/dev04-policy-edit")
    key = next(k for k, f in other["fixes"].items() if f["template"] == "iam_explicit_deny" and "intern" in k)
    dev_path = next(p["id"] for p in other["paths"] if p["nodes"][0] == "user:dev04-developer")
    res2 = prove(ROOT / "dev/dev04-policy-edit", [key], other, [dev_path])
    assert not res2.proven and res2.still_present == [dev_path]

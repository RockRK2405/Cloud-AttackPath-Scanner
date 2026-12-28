"""Run Terraform for scenarios: offline plans and applies into the moto simulator.

Scenario directories contain only resources. A provider file is injected into a temporary
working copy:

* ``plan`` mode: placeholder credentials and every AWS call skipped, so ``terraform plan`` works
  with no AWS account and no secrets (DECISIONS D-003).
* ``sim`` mode: every service endpoint points at a local moto server (DECISIONS D-002).

The Terraform binary is found in ``$PATHBREAKER_TERRAFORM``, then ``.tools/terraform``, then
``PATH``. If ``.tools/tfrc`` exists it is used as ``TF_CLI_CONFIG_FILE`` (local provider mirror,
DECISIONS D-004).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

SIM_ACCOUNT_ID = "123456789012"  # moto's default account; synthetic
AWS_PROVIDER_VERSION = "6.75.0"
REPO_ROOT = Path(__file__).resolve().parents[2]
ASSETS = REPO_ROOT / "scenarios" / "noop_lambda.zip"
SERVICES = ["iam", "sts", "s3", "s3control", "ec2", "lambda", "secretsmanager"]


class TerraformError(RuntimeError):
    pass


def terraform_bin() -> str:
    env = os.environ.get("PATHBREAKER_TERRAFORM")
    if env:
        return env
    local = REPO_ROOT / ".tools" / "terraform"
    if local.exists():
        return str(local)
    found = shutil.which("terraform")
    if not found:
        raise TerraformError("terraform not found: run `make tools` or set PATHBREAKER_TERRAFORM")
    return found


def _env() -> dict[str, str]:
    env = dict(os.environ)
    rc = REPO_ROOT / ".tools" / "tfrc"
    if rc.exists() and "TF_CLI_CONFIG_FILE" not in env:
        env["TF_CLI_CONFIG_FILE"] = str(rc)
    env["CHECKPOINT_DISABLE"] = "1"
    env["TF_IN_AUTOMATION"] = "1"
    # Never let a real profile or real keys leak into a scenario run.
    for k in ("AWS_PROFILE", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        env.pop(k, None)
    return env


def require_local_endpoint(endpoint: str | None) -> str:
    """Sim mode may only talk to a simulator on this machine: never to real AWS."""
    host = urlparse(endpoint or "").hostname
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError(f"sim endpoint must be a loopback address, got {endpoint!r}")
    return str(endpoint)


def provider_block(mode: str, endpoint: str | None = None, region: str = "us-east-1") -> str:
    lines = [
        "# Injected by pathbreaker.tfrun. Do not commit.",
        "terraform {",
        "  required_providers {",
        f'    aws = {{ source = "hashicorp/aws", version = "= {AWS_PROVIDER_VERSION}" }}',
        "  }",
        "}",
        "",
        "locals {",
        f'  account_id = "{SIM_ACCOUNT_ID}"',
        "}",
        "",
        'provider "aws" {',
        f'  region                      = "{region}"',
        '  access_key                  = "placeholder-not-a-real-key"',
        '  secret_key                  = "placeholder-not-a-real-key"',
        "  skip_credentials_validation = true",
        "  skip_requesting_account_id  = true",
        "  skip_metadata_api_check     = true",
        "  skip_region_validation      = true",
        "  default_tags {",
        '    tags = { Project = "pathbreaker", Environment = "lab", ManagedBy = "terraform" }',
        "  }",
    ]
    if mode == "sim":
        require_local_endpoint(endpoint)
        lines.append("  s3_use_path_style = true")
        lines.append("  endpoints {")
        lines += [f'    {s} = "{endpoint}"' for s in SERVICES]
        lines.append("  }")
    lines.append("}")
    return "\n".join(lines) + "\n"


def prepare_workdir(
    src: Path,
    mode: str,
    endpoint: str | None = None,
    workdir: Path | None = None,
    extra_files: dict[str, str] | None = None,
    inject_provider: bool = True,
) -> Path:
    wd = workdir or Path(tempfile.mkdtemp(prefix="pathbreaker-tf-"))
    wd.mkdir(parents=True, exist_ok=True)
    for f in src.iterdir():
        if f.is_file() and (f.suffix in (".tf", ".zip", ".json") and not f.name.startswith("plan")):
            shutil.copy2(f, wd / f.name)
    if ASSETS.exists() and not (wd / ASSETS.name).exists():
        shutil.copy2(ASSETS, wd / ASSETS.name)
    if inject_provider:
        (wd / "_pathbreaker_provider.tf").write_text(provider_block(mode, endpoint))
    for name, text in (extra_files or {}).items():
        (wd / name).write_text(text)
    return wd


def run(args: list[str], cwd: Path, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(  # noqa: S603 - fixed binary, argument list, no shell
        [terraform_bin(), *args],
        cwd=cwd,
        env=_env(),
        capture_output=True,
        text=True,  # noqa: S603
        timeout=900,
    )
    if check and proc.returncode != 0:
        raise TerraformError(f"terraform {' '.join(args)} failed:\n{proc.stdout[-3000:]}\n{proc.stderr[-3000:]}")
    return proc


def init(wd: Path) -> None:
    run(["init", "-input=false", "-no-color", "-backend=false"], wd)


def plan_json(
    src: Path, extra_files: dict[str, str] | None = None, keep: bool = False, inject_provider: bool = True
) -> dict[str, Any]:
    """Offline plan of a scenario directory, returned as ``terraform show -json`` output."""
    wd = prepare_workdir(src, "plan", extra_files=extra_files, inject_provider=inject_provider)
    try:
        init(wd)
        run(["plan", "-input=false", "-no-color", "-refresh=false", "-lock=false", "-out=pb.plan.bin"], wd)
        out = run(["show", "-json", "pb.plan.bin"], wd).stdout
        return dict(json.loads(out))
    finally:
        if not keep:
            shutil.rmtree(wd, ignore_errors=True)


def fmt_check(wd: Path) -> subprocess.CompletedProcess[str]:
    return run(["fmt", "-check", "-diff", "-no-color"], wd, check=False)


def validate(wd: Path) -> subprocess.CompletedProcess[str]:
    return run(["validate", "-no-color"], wd, check=False)


def sim_apply(src: Path, endpoint: str, workdir: Path) -> dict[str, Any]:
    """Apply a scenario into the moto simulator; returns ``terraform show -json`` of the state."""
    wd = prepare_workdir(src, "sim", endpoint=endpoint, workdir=workdir)
    init(wd)
    run(["apply", "-auto-approve", "-input=false", "-no-color", "-lock=false"], wd)
    _sim_dedupe_lambda_statements(endpoint)
    if _sim_bucket_tags(wd, endpoint):
        run(["apply", "-refresh-only", "-auto-approve", "-input=false", "-no-color", "-lock=false"], wd)
    return dict(json.loads(run(["show", "-json"], wd).stdout))


def _sim_client(service: str, endpoint: str) -> Any:
    import boto3

    require_local_endpoint(endpoint)
    return boto3.client(  # type: ignore[call-overload]  # service is a runtime string
        service,
        endpoint_url=endpoint,
        region_name="us-east-1",
        aws_access_key_id="placeholder",
        aws_secret_access_key="placeholder",  # noqa: S106 - simulator only, not a credential
    )


def _sim_dedupe_lambda_statements(endpoint: str) -> int:
    """Work around a simulator gap (DECISIONS D-015).

    AWS rejects a second Lambda permission with the same statement id; moto stores it twice.
    Provider 6.x adds `FunctionURLAllowPublicAccess` itself for a NONE-auth function URL, so an
    explicit `aws_lambda_permission` with that id ends up duplicated, and destroy then waits
    forever for the copy that is left. Remove the extra copies, as AWS would never have stored
    them. Simulator only: the endpoint must be loopback.
    """
    lam = _sim_client("lambda", endpoint)
    removed = 0
    for fn in lam.list_functions().get("Functions", []):
        try:
            stmts = json.loads(lam.get_policy(FunctionName=fn["FunctionName"])["Policy"]).get("Statement", [])
        except lam.exceptions.ResourceNotFoundException:
            continue
        sids = [st.get("Sid") for st in stmts]
        for sid in {x for x in sids if x and sids.count(x) > 1}:
            for _ in range(sids.count(sid) - 1):
                lam.remove_permission(FunctionName=fn["FunctionName"], StatementId=sid)
                removed += 1
    return removed


def _sim_bucket_tags(wd: Path, endpoint: str) -> int:
    """Work around a simulator gap (DECISIONS D-015).

    AWS provider 6.x sends bucket tags inside CreateBucket; moto 5.2.7 ignores them, so the
    buckets come up untagged. Re-apply each bucket's tags, taken from Terraform's own planned
    values, with PutBucketTagging. Simulator only: the endpoint must be loopback.
    """
    require_local_endpoint(endpoint)
    run(["plan", "-input=false", "-no-color", "-lock=false", "-out=pb-tags.plan.bin"], wd)
    doc = json.loads(run(["show", "-json", "pb-tags.plan.bin"], wd).stdout)
    s3 = _sim_client("s3", endpoint)
    n = 0
    for r in (doc.get("planned_values", {}).get("root_module", {}) or {}).get("resources", []):
        tags = r.get("values", {}).get("tags_all") or {}
        if r.get("type") == "aws_s3_bucket" and tags:
            s3.put_bucket_tagging(
                Bucket=r["values"]["bucket"],
                Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in sorted(tags.items())]},
            )
            n += 1
    return n


def sim_destroy(workdir: Path) -> None:
    provider = (workdir / "_pathbreaker_provider.tf").read_text()
    if "endpoints {" not in provider:
        raise ValueError("refusing to destroy: work dir is not a simulator work dir")
    run(["destroy", "-auto-approve", "-input=false", "-no-color", "-lock=false"], workdir)

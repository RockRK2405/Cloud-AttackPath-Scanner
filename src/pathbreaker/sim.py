"""Simulated cloud: a local moto server that speaks the AWS APIs (DECISIONS D-002).

The workflow is the same as the real lab, only the endpoint differs:

    deploy (real ``terraform apply`` into moto) → scan (the real boto3 collectors, through
    AccountGuard) → destroy (``terraform destroy``) → verify-empty (read-only listing).

moto stores resources and returns the same API shapes as AWS, but it does **not** enforce IAM or
network rules. The simulator tests the collectors and the deploy/destroy plumbing, not whether
an attack would actually work. Path decisions always come from PathBreaker's own evaluator.
"""

from __future__ import annotations

import contextlib
import os
import socket
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pathbreaker.tfrun import SIM_ACCOUNT_ID, require_local_endpoint, sim_apply, sim_destroy

SIM_ENV = {
    "AWS_ACCESS_KEY_ID": "placeholder-not-a-real-key",
    "AWS_SECRET_ACCESS_KEY": "placeholder-not-a-real-key",
    "AWS_REGION": "us-east-1",
    "AWS_DEFAULT_REGION": "us-east-1",
    "PATHBREAKER_ALLOWED_ACCOUNTS": SIM_ACCOUNT_ID,
    # moto only knows AWS-managed policies (AdministratorAccess, ...) when asked to load them.
    "MOTO_IAM_LOAD_MANAGED_POLICIES": "true",
}


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@contextlib.contextmanager
def sim_environment() -> Iterator[None]:
    """Placeholder credentials for the simulator; real profiles are hidden for the duration."""
    saved = {k: os.environ.get(k) for k in [*SIM_ENV, "AWS_PROFILE", "AWS_SESSION_TOKEN"]}
    os.environ.update(SIM_ENV)
    os.environ.pop("AWS_PROFILE", None)
    os.environ.pop("AWS_SESSION_TOKEN", None)
    try:
        yield
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


@contextlib.contextmanager
def moto_server(port: int | None = None) -> Iterator[str]:
    from moto.server import ThreadedMotoServer

    port = port or _free_port()
    server = ThreadedMotoServer(ip_address="127.0.0.1", port=port, verbose=False)
    server.start()
    endpoint = f"http://127.0.0.1:{port}"
    try:
        for _ in range(50):
            with contextlib.suppress(OSError), socket.create_connection(("127.0.0.1", port), timeout=0.2):
                break
            time.sleep(0.1)
        yield endpoint
    finally:
        server.stop()


def guard(endpoint: str) -> Any:
    from pathbreaker.inputs.aws.guard import AccountGuard

    return AccountGuard(endpoint_url=require_local_endpoint(endpoint))


def scan_endpoint(endpoint: str) -> tuple[Any, dict[str, float]]:
    from pathbreaker.inputs.aws.collect import collect

    return collect(guard(endpoint))


def leftovers(endpoint: str) -> dict[str, list[str]]:
    """Read-only check that nothing from a lab is left (ignores moto's built-in defaults)."""
    g = guard(endpoint)
    out: dict[str, list[str]] = {}
    iam = g.client("iam")
    out["iam_users"] = [u["UserName"] for u in iam.paginate("list_users", "Users")]
    out["iam_roles"] = [r["RoleName"] for r in iam.paginate("list_roles", "Roles") if not r["Path"].startswith("/aws-")]
    out["iam_groups"] = [x["GroupName"] for x in iam.paginate("list_groups", "Groups")]
    out["iam_policies"] = [p["PolicyName"] for p in iam.paginate("list_policies", "Policies", Scope="Local")]
    ec2 = g.client("ec2")
    out["ec2_instances"] = [
        i["InstanceId"]
        for r in ec2.paginate("describe_instances", "Reservations")
        for i in r["Instances"]
        if i["State"]["Name"] != "terminated"
    ]
    out["vpcs"] = [v["VpcId"] for v in ec2.paginate("describe_vpcs", "Vpcs") if not v.get("IsDefault")]
    out["security_groups"] = [
        s["GroupId"] for s in ec2.paginate("describe_security_groups", "SecurityGroups") if s["GroupName"] != "default"
    ]
    out["s3_buckets"] = [b["Name"] for b in g.client("s3").list_buckets().get("Buckets", [])]
    out["lambda_functions"] = [f["FunctionName"] for f in g.client("lambda").paginate("list_functions", "Functions")]
    out["secrets"] = [s["Name"] for s in g.client("secretsmanager").paginate("list_secrets", "SecretList")]
    return {k: v for k, v in out.items() if v}


@dataclass
class SimRun:
    scenario: str
    endpoint: str
    state: dict[str, Any]
    inventory: Any
    timings: dict[str, float]
    leftovers: dict[str, list[str]]
    deploy_seconds: float
    destroy_seconds: float


def run_scenario(src: Path, workdir: Path, endpoint: str | None = None) -> SimRun:
    """deploy → scan → destroy → verify-empty for one scenario directory."""
    with sim_environment(), contextlib.ExitStack() as stack:
        ep = endpoint or stack.enter_context(moto_server())
        t0 = time.perf_counter()
        state = sim_apply(src, ep, workdir)
        t1 = time.perf_counter()
        try:
            inv, timings = scan_endpoint(ep)
        finally:
            t2 = time.perf_counter()
            sim_destroy(workdir)
            t3 = time.perf_counter()
        left = leftovers(ep)
        return SimRun(src.name, ep, state, inv, timings, left, round(t1 - t0, 2), round(t3 - t2, 2))

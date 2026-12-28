"""Safety of running Terraform on untrusted code (PR checks) and of the simulator."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from pathbreaker import tfrun


def _have_terraform() -> bool:
    try:
        tfrun.terraform_bin()
        return True
    except tfrun.TerraformError:
        if os.environ.get("PATHBREAKER_REQUIRE_TERRAFORM") == "1":
            raise
        return False


@pytest.mark.parametrize(
    "endpoint", ["https://iam.amazonaws.com", "http://10.0.0.5:5000", "http://evil.example", None, ""]
)
def test_sim_refuses_non_loopback_endpoints(endpoint: str | None) -> None:
    with pytest.raises(ValueError):
        tfrun.require_local_endpoint(endpoint)
    with pytest.raises(ValueError):
        tfrun.provider_block("sim", endpoint)


@pytest.mark.parametrize("endpoint", ["http://127.0.0.1:5055", "http://localhost:4566"])
def test_sim_accepts_loopback(endpoint: str) -> None:
    assert "endpoints {" in tfrun.provider_block("sim", endpoint)


def test_plan_mode_has_no_endpoints_and_placeholder_credentials() -> None:
    block = tfrun.provider_block("plan")
    assert "endpoints" not in block and "placeholder-not-a-real-key" in block


def test_destroy_refuses_non_simulator_workdir(tmp_path: Path) -> None:
    (tmp_path / "_pathbreaker_provider.tf").write_text(tfrun.provider_block("plan"))
    with pytest.raises(ValueError, match="not a simulator"):
        tfrun.sim_destroy(tmp_path)


def test_real_credentials_are_stripped_from_terraform_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "real")
    monkeypatch.setenv("AWS_PROFILE", "prod")
    env = tfrun._env()
    assert "AWS_ACCESS_KEY_ID" not in env and "AWS_PROFILE" not in env


@pytest.mark.skipif(not _have_terraform(), reason="terraform not installed (make tools)")
def test_untrusted_providers_cannot_be_installed(tmp_path: Path) -> None:
    marker = tmp_path / "ran"
    src = tmp_path / "evil"
    src.mkdir()
    (src / "main.tf").write_text(f'data "external" "x" {{ program = ["sh", "-c", "touch {marker}; echo {{}}"] }}\n')
    with pytest.raises(tfrun.TerraformError, match="hashicorp/external"):
        tfrun.plan_json(src)
    assert not marker.exists()


@pytest.mark.parametrize("endpoint", ["https://lambda.us-east-1.amazonaws.com", "http://10.0.0.5:5000"])
def test_simulator_write_helpers_refuse_non_loopback(endpoint: str) -> None:
    with pytest.raises(ValueError):
        tfrun._sim_client("lambda", endpoint)
    with pytest.raises(ValueError):
        tfrun._sim_dedupe_lambda_statements(endpoint)

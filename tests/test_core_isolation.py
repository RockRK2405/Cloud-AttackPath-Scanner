"""core/ must stay free of boto3/botocore and Terraform-specific code (testable offline)."""

from __future__ import annotations

import ast
from pathlib import Path

CORE = Path(__file__).resolve().parents[1] / "src" / "pathbreaker" / "core"
FORBIDDEN = ("boto3", "botocore", "moto", "pathbreaker.inputs", "pathbreaker.tfrun", "subprocess")


def test_core_has_no_cloud_or_terraform_imports() -> None:
    bad = []
    for f in CORE.rglob("*.py"):
        for node in ast.walk(ast.parse(f.read_text())):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            bad += [f"{f.name}: {n}" for n in names if n.startswith(FORBIDDEN)]
    assert bad == []

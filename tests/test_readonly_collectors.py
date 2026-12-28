"""Static check: collectors only ever call read-only AWS operations.

Every method called on a client object inside ``inputs/aws`` must be ``describe_*``, ``get_*``,
``list_*``, ``get_paginator``/``paginate`` (whose operation names are also checked), or
``sts.get_caller_identity``. This complements the runtime :class:`ReadOnlyClient` check.
"""

from __future__ import annotations

import ast
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src" / "pathbreaker"
FILES = [*sorted((SRC / "inputs" / "aws").rglob("*.py")), SRC / "sim.py"]
OK_HELPERS = {"get_paginator", "paginate", "can_paginate"}


def _is_client_call(node: ast.AST) -> bool:
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "client"


def _calls_in(tree: ast.AST, fname: str) -> list[tuple[str, str, int]]:
    """Methods called on objects created by ``<something>.client("service")``."""
    clients = {
        t.id
        for n in ast.walk(tree)
        if isinstance(n, ast.Assign) and _is_client_call(n.value)
        for t in n.targets
        if isinstance(t, ast.Name)
    }
    out = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
            continue
        tgt = node.func.value
        if (isinstance(tgt, ast.Name) and tgt.id in clients) or _is_client_call(tgt):
            out.append((fname, node.func.attr, node.lineno))
            if node.func.attr in ("paginate", "get_paginator") and node.args and isinstance(node.args[0], ast.Constant):
                out.append((fname, str(node.args[0].value), node.lineno))
    return out


def _calls() -> list[tuple[str, str, int]]:
    return [c for f in FILES for c in _calls_in(ast.parse(f.read_text()), f.name)]


def _bad(calls: list[tuple[str, str, int]]) -> list[tuple[str, str, int]]:
    return [c for c in calls if not (c[1].startswith(("describe_", "get_", "list_")) or c[1] in OK_HELPERS)]


def test_collectors_only_read() -> None:
    calls = _calls()
    assert len(calls) > 25  # the scan really found the client calls
    assert _bad(calls) == []


def test_static_check_would_catch_a_write() -> None:
    src = (
        "def f(guard):\n"
        "    s3 = guard.client('s3')\n"
        "    s3.list_buckets()\n"
        "    s3.put_bucket_policy(Bucket='b', Policy='{}')\n"
        "    guard.client('iam').create_user(UserName='x')\n"
        "    guard.client('ec2').paginate('terminate_instances', 'X')\n"
    )
    assert [c[1] for c in _bad(_calls_in(ast.parse(src), "x.py"))] == [
        "put_bucket_policy",
        "create_user",
        "terminate_instances",
    ]

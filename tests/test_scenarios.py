"""Regression: dev and PR scenarios must match their ground truth exactly.

Held-out scenarios are deliberately *not* tested here: they are only scored by ``make eval``
so that rules are not tuned against them.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from pathbreaker.core.analysis import analyse, diff_results
from pathbreaker.inputs.terraform import inventory_from_tf_json, load_tf_json

ROOT = Path(__file__).resolve().parents[1] / "scenarios"
DEV = sorted(p for p in (ROOT / "dev").iterdir() if (p / "plan.json").exists())


def run(d: Path):  # type: ignore[no-untyped-def]
    return analyse(inventory_from_tf_json(load_tf_json(str(d / "plan.json"))))


@pytest.mark.parametrize("d", DEV, ids=[d.name for d in DEV])
def test_dev_scenario_matches_ground_truth(d: Path) -> None:
    gt = yaml.safe_load((d / "ground_truth.yaml").read_text())
    a = run(d)
    got = {tuple(p.nodes): p for p in a.paths}
    want = {tuple(p["nodes"]): p for p in gt["expected_paths"]}
    assert set(got) == set(want)
    for sig, exp in want.items():
        if "expected_confidence" in exp:
            assert got[sig].confidence.value == exp["expected_confidence"]
    if gt["safe"]:
        assert not a.paths
    found = {(f.category, f.resource) for f in a.graph.findings}
    assert found == {(m["category"], m["resource"]) for m in gt["expected_misconfigurations"]}


CASES = yaml.safe_load((ROOT / "pr" / "cases.yaml").read_text())


@pytest.mark.parametrize("case", CASES["cases"], ids=[c["head"] for c in CASES["cases"]])
def test_pr_case_verdict(case: dict[str, object]) -> None:
    base = run(ROOT / "pr" / CASES["base"]).to_dict()
    head = run(ROOT / "pr" / str(case["head"])).to_dict()
    d = diff_results(base, head)
    assert d["verdict"] == case["verdict"]
    assert {tuple(p["nodes"]) for p in d["added"]} == {tuple(x) for x in case["new_paths"]}  # type: ignore[union-attr]

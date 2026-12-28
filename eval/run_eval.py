"""Run the evaluation defined in docs/EVALUATION.md and write results/*.json.

    python eval/run_eval.py                 # everything (about 15 minutes, 4 workers)
    python eval/run_eval.py --skip-sim      # plan-mode, PR check and fixes only (about 2 minutes)

Tools:
  A-plan   PathBreaker on committed `terraform plan` JSON (what the PR check sees)
  A-state  PathBreaker on `terraform show -json` state after applying into the simulator
  A-live   PathBreaker's live boto3 collectors against the simulator
  B        Prowler CLI (separate venv, .tools/prowler-venv) against the same simulator deployment
  C        Prowler Attack Paths: needs Prowler App + Neo4j + a real account; not run (see summary)

Every number in README.md comes from the files this script writes; see eval/render_summary.py.
"""

from __future__ import annotations

import argparse
import itertools
import json
import logging
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ProcessPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from eval.metrics import add, match_findings, match_paths, prf  # noqa: E402
from pathbreaker import __version__, tfrun  # noqa: E402
from pathbreaker.core.analysis import analyse, diff_results  # noqa: E402
from pathbreaker.core.model import Inventory  # noqa: E402
from pathbreaker.inputs.terraform import inventory_from_tf_json, load_tf_json  # noqa: E402

RESULTS = ROOT / "results"
PROWLER = ROOT / ".tools" / "prowler-venv" / "bin" / "prowler"
PROWLER_SERVICES = ["ec2", "iam", "s3", "awslambda", "secretsmanager"]
SETS = ("dev", "heldout")


def scenarios() -> list[Path]:
    return [d for s in SETS for d in sorted((ROOT / "scenarios" / s).iterdir()) if (d / "ground_truth.yaml").exists()]


def gt(d: Path) -> dict[str, Any]:
    return dict(yaml.safe_load((d / "ground_truth.yaml").read_text()))


def score(d: Path, a: dict[str, Any]) -> dict[str, Any]:
    g = gt(d)
    exp_f = [(m["category"], m["resource"]) for m in g["expected_misconfigurations"]]
    got_f = [(f["category"], f["resource"]) for f in a["findings"]]
    return {
        "paths": match_paths(g["expected_paths"], a["paths"]),
        "findings": match_findings(exp_f, got_f),
        "reported_paths": [
            {"nodes": p["nodes"], "confidence": p["confidence"], "score": p["score"]["score"]} for p in a["paths"]
        ],
        "not_assessed": len(a["not_assessed"]),
    }


def _median_time(fn: Any, n: int = 5) -> float:
    ts = []
    for _ in range(n):
        t = time.perf_counter()
        fn()
        ts.append(time.perf_counter() - t)
    return round(statistics.median(ts), 4)


# ---- A-plan ------------------------------------------------------------------------------------
def run_plan_mode() -> dict[str, Any]:
    out = {}
    for d in scenarios():
        doc = load_tf_json(str(d / "plan.json"))
        a = analyse(inventory_from_tf_json(doc)).to_dict()
        secs = _median_time(lambda doc=doc: analyse(inventory_from_tf_json(doc)))
        out[f"{d.parent.name}/{d.name}"] = {**score(d, a), "seconds_median_of_5": secs}
    return out


# ---- A-state, A-live, B (one simulator deployment per scenario) ----------------------------------
def _sim_one(d: Path, with_prowler: bool) -> dict[str, Any]:
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    from pathbreaker.inputs.aws.collect import collect
    from pathbreaker.sim import guard, leftovers, moto_server, sim_environment
    from pathbreaker.tfrun import sim_apply, sim_destroy

    res: dict[str, Any] = {}
    wd = Path(tempfile.mkdtemp(prefix="pb-eval-"))
    with sim_environment(), moto_server() as ep:
        t = time.perf_counter()
        state = sim_apply(d, ep, wd)
        res["deploy_seconds"] = round(time.perf_counter() - t, 2)
        try:
            a_state = analyse(inventory_from_tf_json(state)).to_dict()
            res["A-state"] = score(d, a_state)
            live: list[Any] = []
            res["live_collect_seconds_median_of_5"] = _median_time(lambda: live.append(collect(guard(ep))[0]))
            inv: Inventory = live[0]
            a_live = analyse(inv).to_dict()
            res["A-live"] = {**score(d, a_live), "gaps": [g.model_dump() for g in inv.gaps]}
            if with_prowler:
                res["B"] = _prowler(d, ep, inv)
        finally:
            t = time.perf_counter()
            sim_destroy(wd)
            res["destroy_seconds"] = round(time.perf_counter() - t, 2)
            res["leftovers"] = leftovers(ep)
    shutil.rmtree(wd, ignore_errors=True)
    return res


def _prowler(d: Path, endpoint: str, inv: Inventory) -> dict[str, Any]:
    from eval.normalize_prowler import normalise

    out = Path(tempfile.mkdtemp(prefix="pb-prowler-"))
    env = dict(os.environ, AWS_ENDPOINT_URL=endpoint)
    t = time.perf_counter()
    p = subprocess.run(  # noqa: S603
        [
            str(PROWLER),
            "aws",
            "--service",
            *PROWLER_SERVICES,
            "-f",
            "us-east-1",
            "-M",
            "json-ocsf",
            "-o",
            str(out),
            "-F",
            "scan",
            "--no-banner",
            "--ignore-exit-code-3",
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=1800,
    )
    secs = round(time.perf_counter() - t, 2)
    norm = normalise(out / "scan.ocsf.json", inv)
    g = gt(d)
    exp_f = [(m["category"], m["resource"]) for m in g["expected_misconfigurations"]]
    errors = [
        line.strip()
        for line in (p.stdout + p.stderr).splitlines()
        if "NotImplementedError" in line or ("ERROR" in line and "Traceback" not in line)
    ][:40]
    shutil.rmtree(out, ignore_errors=True)
    return {
        "findings": match_findings(exp_f, [tuple(x) for x in norm["findings"]]),
        "seconds": secs,
        "returncode": p.returncode,
        "informational": norm["informational"],
        "unmapped": norm["unmapped"],
        "total_ocsf_findings": norm["total_ocsf_findings"],
        "errors": errors,
    }


def _sim_one_safe(d: Path, with_prowler: bool) -> dict[str, Any]:
    try:
        return _sim_one(d, with_prowler)
    except Exception as e:  # a failed deployment is reported, never silently dropped
        return {"error": f"{type(e).__name__}: {str(e)[-600:]}"}


def run_sim(with_prowler: bool, workers: int) -> dict[str, Any]:
    ds = scenarios()
    with ProcessPoolExecutor(max_workers=workers) as ex:
        results = list(ex.map(_sim_one_safe, ds, itertools.repeat(with_prowler)))
    return {f"{d.parent.name}/{d.name}": r for d, r in zip(ds, results, strict=True)}


# ---- fixes ---------------------------------------------------------------------------------------
def _estate() -> Inventory:
    """All vulnerable dev + held-out scenarios merged into one account (Terraform ids namespaced)."""

    def rewrite(x: Any, ns: str) -> Any:
        if isinstance(x, str) and x.startswith("tf:"):
            return f"tf:{ns}/{x[3:]}"
        if isinstance(x, dict):
            return {k: rewrite(v, ns) for k, v in x.items()}
        if isinstance(x, list):
            return [rewrite(v, ns) for v in x]
        return x

    merged: dict[str, Any] | None = None
    for d in scenarios():
        if gt(d)["safe"]:
            continue
        inv = inventory_from_tf_json(load_tf_json(str(d / "plan.json"))).model_dump(mode="json")
        inv = rewrite(inv, d.name)
        if merged is None:
            merged = inv
            continue
        for k, v in inv.items():
            if isinstance(v, list):
                merged[k].extend(v)
    assert merged is not None
    return Inventory.model_validate(merged)


def run_fixes(prove_fixes: bool) -> dict[str, Any]:
    estate = analyse(_estate(), ks=(1, 3, 5)).to_dict()
    out: dict[str, Any] = {
        "estate": {
            "paths": estate["summary"]["paths"],
            "high": estate["summary"]["high"],
            "plans": [
                {k: p[k] for k in ("k", "keys", "method", "pct_paths", "pct_score")} for p in estate["fix_plans"]
            ],
            "choke_points": estate["choke_points"][:5],
        }
    }
    per: dict[str, Any] = {}
    for d in scenarios():
        if gt(d)["safe"]:
            continue
        a = analyse(inventory_from_tf_json(load_tf_json(str(d / "plan.json"))), ks=(1, 3, 5)).to_dict()
        if a["summary"]["high"]:
            per[d.name] = {str(p["k"]): p["pct_score"] for p in a["fix_plans"]}
    out["per_scenario_pct_high_score_removed"] = per
    proofs = {}
    if prove_fixes:
        from pathbreaker.fixgen import choose_keys, prove

        for d in scenarios():
            if gt(d)["safe"]:
                continue
            before = analyse(inventory_from_tf_json(load_tf_json(str(d / "plan.json")))).to_dict()
            keys, targeted = choose_keys(before, None, 1)
            if not keys:
                proofs[d.name] = {"proven": False, "reason": "no fix candidate"}
                continue
            r = prove(d, keys, before, targeted)
            proofs[d.name] = {
                "proven": r.proven,
                "checks": r.checks,
                "unsupported": r.unsupported,
                "keys": keys,
                "templated": [k for k in keys if before["fixes"][k]["template"]],
                "high_before": before["summary"]["high"],
                "high_after": r.after.get("summary", {}).get("high"),
            }
    out["proofs"] = proofs
    return out


# ---- PR check --------------------------------------------------------------------------------------
def run_pr() -> dict[str, Any]:
    pr = ROOT / "scenarios" / "pr"
    cases = yaml.safe_load((pr / "cases.yaml").read_text())
    base = analyse(inventory_from_tf_json(load_tf_json(str(pr / cases["base"] / "plan.json")))).to_dict()
    out = []
    for c in cases["cases"]:
        head = analyse(inventory_from_tf_json(load_tf_json(str(pr / c["head"] / "plan.json")))).to_dict()
        d = diff_results(base, head)
        out.append(
            {
                "head": c["head"],
                "expected": c["verdict"],
                "got": d["verdict"],
                "correct": d["verdict"] == c["verdict"],
                "new_paths_exact": {tuple(p["nodes"]) for p in d["added"]} == {tuple(x) for x in c["new_paths"]},
            }
        )
    return {"cases": out, "accuracy": round(sum(c["correct"] for c in out) / len(out), 3), "n": len(out)}


def versions() -> dict[str, Any]:
    def cmd(args: list[str]) -> str:
        try:
            env = dict(os.environ, CHECKPOINT_DISABLE="1")
            out = subprocess.run(args, capture_output=True, text=True, timeout=120, env=env)  # noqa: S603
            return out.stdout.strip().splitlines()[0]
        except (OSError, IndexError, subprocess.SubprocessError):
            return "not available"

    import boto3
    import moto
    import networkx

    return {
        "date_utc": datetime.now(UTC).strftime("%Y-%m-%d %H:%M"),
        "pathbreaker": __version__,
        "python": platform.python_version(),
        "platform": platform.platform(),
        "cpus": os.cpu_count(),
        "terraform": cmd([tfrun.terraform_bin(), "version"]),
        "aws_provider": tfrun.AWS_PROVIDER_VERSION,
        "boto3": boto3.__version__,
        "moto": moto.__version__,
        "networkx": networkx.__version__,
        "prowler": cmd([str(PROWLER), "--version"]) if PROWLER.exists() else "not installed",
        "prowler_attack_paths": "not run: requires Prowler App (API, UI, Neo4j) and a real AWS account",
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-sim", action="store_true")
    ap.add_argument("--skip-prowler", action="store_true")
    ap.add_argument("--skip-proofs", action="store_true")
    ap.add_argument("--workers", type=int, default=4)
    args = ap.parse_args()
    RESULTS.mkdir(exist_ok=True)

    def write(name: str, data: Any) -> None:
        (RESULTS / name).write_text(json.dumps(data, indent=1, sort_keys=True, default=list) + "\n")
        print("wrote", RESULTS / name, flush=True)

    write("versions.json", versions())
    plan = run_plan_mode()
    write("plan_mode.json", plan)
    first = RESULTS / "heldout_first_run.json"
    if not first.exists():  # frozen record of the first look at the held-out set (never overwritten)
        write(first.name, {k: v for k, v in plan.items() if k.startswith("heldout/")})
    write("pr_check.json", run_pr())
    write("fixes.json", run_fixes(not args.skip_proofs))
    if not args.skip_sim:
        write("sim_mode.json", run_sim(not args.skip_prowler and PROWLER.exists(), args.workers))
    from eval.render_summary import render

    render()


if __name__ == "__main__":
    main()


__all__ = ["add", "prf"]

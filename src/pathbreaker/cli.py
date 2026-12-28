"""PathBreaker command line.

pathbreaker scan        live AWS (read-only, account allowlist) or the simulator (--endpoint-url)
pathbreaker scan-plan   Terraform plan JSON, or a directory (planned offline)
pathbreaker diff        base vs head: fails only on new high-risk paths
pathbreaker report      re-render an analysis as html / sarif / md / json
pathbreaker fix         template fix + proof (fmt, validate, plan, rebuilt graph)
pathbreaker sim ...     the moto-based simulated cloud
pathbreaker demo        offline demo, no AWS and no Terraform needed
"""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
import time
from pathlib import Path
from typing import Annotated, Any

import typer

from pathbreaker import __version__
from pathbreaker.core.analysis import analyse, diff_results
from pathbreaker.core.model import Inventory
from pathbreaker.inputs.terraform import inventory_from_tf_json, load_tf_json

app = typer.Typer(add_completion=False, no_args_is_help=True, help="Read-only AWS attack-path analysis.")
sim_app = typer.Typer(no_args_is_help=True, help="Simulated cloud (moto): deploy → scan → destroy → verify.")
app.add_typer(sim_app, name="sim")

OutDir = Annotated[Path, typer.Option("--out", "-o", help="Directory for analysis.json, report.html, results.sarif")]


def _echo_paths(a: dict[str, Any], limit: int = 15) -> None:
    s = a["summary"]
    typer.echo(
        f"{s['paths']} attack paths ({s['high']} high, {s['medium']} medium, {s['low']} low), "
        f"{s['findings']} misconfigurations, {s['not_assessed']} not assessed"
    )
    for p in a["paths"][:limit]:
        typer.echo(
            f"  [{p['score']['band']:>6} {p['score']['score']:>5}] {p['confidence']:<9} {p['id']}  "
            + " -> ".join(p["nodes"])
        )
    for plan in a["fix_plans"]:
        typer.echo(f"  top-{plan['k']} fixes ({plan['method']}): break {plan['pct_paths']}% of high-risk paths")


def write_outputs(a: dict[str, Any], out: Path, tf_dir: Path | None = None, title: str = "PathBreaker report") -> None:
    from pathbreaker.report.html import render_html
    from pathbreaker.report.sarif import to_sarif

    out.mkdir(parents=True, exist_ok=True)
    (out / "analysis.json").write_text(json.dumps(a, indent=1, sort_keys=True) + "\n")
    (out / "report.html").write_text(render_html(a, title))
    (out / "results.sarif").write_text(json.dumps(to_sarif(a, tf_dir), indent=1) + "\n")
    typer.echo(f"wrote {out}/analysis.json, report.html, results.sarif")


def _analysis_of(inv: Inventory) -> dict[str, Any]:
    return analyse(inv).to_dict()


def load_any(path: Path, plan_offline: bool = True) -> tuple[dict[str, Any], Path | None]:
    """An analysis JSON, a ``terraform show -json`` file, or a Terraform directory."""
    if path.is_dir():
        from pathbreaker import tfrun

        try:
            tfrun.terraform_bin()
            have_tf = plan_offline
        except tfrun.TerraformError:
            have_tf = False
        if have_tf:
            doc = tfrun.plan_json(path)
        elif (path / "plan.json").exists():
            doc = load_tf_json(str(path / "plan.json"))
        else:
            raise typer.BadParameter(f"{path}: no terraform binary and no plan.json")
        return _analysis_of(inventory_from_tf_json(doc)), path
    doc = load_tf_json(str(path))
    if "paths" in doc and "summary" in doc:
        return doc, None
    return _analysis_of(inventory_from_tf_json(doc)), None


@app.command()
def version() -> None:
    """Print the version."""
    typer.echo(__version__)


@app.command()
def scan(
    out: OutDir = Path("scan-output"),
    endpoint_url: Annotated[str | None, typer.Option(help="Simulator endpoint (loopback only)")] = None,
    region: Annotated[str | None, typer.Option()] = None,
) -> None:
    """Scan a live account (read-only). Needs PATHBREAKER_ALLOWED_ACCOUNTS to contain the account id."""
    from pathbreaker.inputs.aws.collect import collect
    from pathbreaker.inputs.aws.guard import AccountGuard, GuardError

    if endpoint_url:
        from pathbreaker.tfrun import require_local_endpoint

        require_local_endpoint(endpoint_url)
    try:
        guard = AccountGuard(endpoint_url=endpoint_url, region=region)
    except GuardError as e:
        typer.echo(f"refusing to scan: {e}", err=True)
        raise typer.Exit(2) from e
    t = time.perf_counter()
    inv, timings = collect(guard)
    a = _analysis_of(inv)
    a["timings"] = {"collect": timings, "total_seconds": round(time.perf_counter() - t, 3)}
    _echo_paths(a)
    write_outputs(a, out, title=f"PathBreaker scan of {inv.account_id}")


@app.command("scan-plan")
def scan_plan(
    target: Annotated[Path, typer.Argument(help="plan JSON (terraform show -json) or a Terraform directory")],
    out: OutDir = Path("scan-output"),
    resolve: Annotated[bool, typer.Option(help="Apply into a throw-away simulator to resolve unknown values")] = False,
) -> None:
    """Analyse Terraform before it is applied."""
    if resolve:
        if not target.is_dir():
            raise typer.BadParameter("--resolve needs a Terraform directory")
        from pathbreaker.sim import moto_server, sim_environment
        from pathbreaker.tfrun import sim_apply, sim_destroy

        wd = Path(tempfile.mkdtemp(prefix="pathbreaker-resolve-"))
        with sim_environment(), moto_server() as ep:
            state = sim_apply(target, ep, wd)
            sim_destroy(wd)
        shutil.rmtree(wd, ignore_errors=True)
        a = _analysis_of(inventory_from_tf_json(state))
        tf_dir: Path | None = target
    else:
        a, tf_dir = load_any(target)
    _echo_paths(a)
    write_outputs(a, out, tf_dir, title=f"PathBreaker plan scan of {target.name}")


@app.command()
def diff(
    base: Annotated[Path, typer.Argument(help="base: analysis JSON, plan JSON or Terraform dir")],
    head: Annotated[Path, typer.Argument(help="head: analysis JSON, plan JSON or Terraform dir")],
    out: OutDir = Path("pr-check"),
) -> None:
    """Compare two states. Exit code 1 only if the head adds a new high-risk path."""
    from pathbreaker.report.markdown import pr_comment

    b, _ = load_any(base)
    h, tf_dir = load_any(head)
    d = diff_results(b, h)
    write_outputs(h, out, tf_dir, title="PathBreaker PR check (head)")
    (out / "diff.json").write_text(json.dumps(d, indent=1, sort_keys=True) + "\n")
    (out / "pr-comment.md").write_text(pr_comment(d, h))
    typer.echo(
        f"verdict: {d['verdict']}  added {len(d['added'])}  removed {len(d['removed'])}  new high {len(d['new_high'])}"
    )
    for p in d["new_high"]:
        typer.echo("  NEW HIGH " + " -> ".join(p["nodes"]))
    raise typer.Exit(1 if d["verdict"] == "fail" else 0)


@app.command()
def report(
    analysis: Annotated[Path, typer.Argument(help="analysis.json")],
    fmt: Annotated[str, typer.Option("--format", "-f", help="html | sarif | json")] = "html",
    out: Annotated[Path | None, typer.Option("--out", "-o")] = None,
    tf_dir: Annotated[Path | None, typer.Option(help="Terraform dir, for SARIF file/line locations")] = None,
) -> None:
    """Render an analysis in another format."""
    from pathbreaker.report.html import render_html
    from pathbreaker.report.sarif import to_sarif

    a, _ = load_any(analysis)
    if fmt == "html":
        text = render_html(a)
    elif fmt == "sarif":
        text = json.dumps(to_sarif(a, tf_dir), indent=1)
    elif fmt == "json":
        text = json.dumps(a, indent=1, sort_keys=True)
    else:
        raise typer.BadParameter("format must be html, sarif or json")
    if out:
        out.write_text(text + "\n")
        typer.echo(f"wrote {out}")
    else:
        sys.stdout.write(text + "\n")


@app.command()
def fix(
    tf_dir: Annotated[Path, typer.Argument(help="Terraform directory to fix")],
    path_id: Annotated[str | None, typer.Option("--path", help="Fix one path (id from the report)")] = None,
    k: Annotated[int, typer.Option(help="Otherwise use the top-k fix plan")] = 1,
    out: OutDir = Path("fix-output"),
    write: Annotated[bool, typer.Option(help="Also copy the proven fix files into TF_DIR (no git, no apply)")] = False,
) -> None:
    """Generate template fixes and prove them by re-planning. Never applies or merges."""
    from pathbreaker.fixgen import choose_keys, pr_body, prove

    before, _ = load_any(tf_dir)
    keys, targeted = choose_keys(before, path_id, k)
    if not keys:
        typer.echo("nothing to fix: no high-risk path has a fix")
        raise typer.Exit(0)
    res = prove(tf_dir, keys, before, targeted)
    out.mkdir(parents=True, exist_ok=True)
    for name, text in res.files.items():
        (out / name).write_text(text)
    (out / "proof.json").write_text(json.dumps(res.to_dict(), indent=1, sort_keys=True) + "\n")
    (out / "pr-body.md").write_text(pr_body(res))
    for key, why in res.unsupported.items():
        typer.echo(f"manual change needed: {before['fixes'][key]['title']}: {why}")
    typer.echo(f"checks: {res.checks}")
    typer.echo(f"proven: {res.proven}  (files and PR description in {out}/)")
    if res.proven and write:
        for name, text in res.files.items():
            (tf_dir / name).write_text(text)
        typer.echo(f"copied {len(res.files)} file(s) into {tf_dir}; review, commit and open a PR yourself")
    raise typer.Exit(0 if res.proven else 1)


@sim_app.command("run")
def sim_run(
    scenarios: Annotated[list[Path], typer.Argument(help="Scenario directories")],
    out: OutDir = Path("sim-output"),
) -> None:
    """For each scenario: terraform apply into moto → live scan → terraform destroy → verify empty."""
    from pathbreaker.sim import run_scenario

    failed = False
    for sc in scenarios:
        wd = Path(tempfile.mkdtemp(prefix="pathbreaker-sim-"))
        r = run_scenario(sc, wd)
        shutil.rmtree(wd, ignore_errors=True)
        a = _analysis_of(r.inventory)
        a["timings"] = {"collect": r.timings, "deploy_seconds": r.deploy_seconds, "destroy_seconds": r.destroy_seconds}
        typer.echo(
            f"== {sc.name}: deployed in {r.deploy_seconds}s, destroyed in {r.destroy_seconds}s, "
            f"leftovers: {r.leftovers or 'none'}"
        )
        _echo_paths(a)
        write_outputs(a, out / sc.name, sc, title=f"PathBreaker simulated scan of {sc.name}")
        failed |= bool(r.leftovers)
    raise typer.Exit(1 if failed else 0)


@sim_app.command("serve")
def sim_serve(port: Annotated[int, typer.Option()] = 5055) -> None:
    """Run the simulator in the foreground (Ctrl-C to stop). Point --endpoint-url at it."""
    from pathbreaker.sim import SIM_ENV, moto_server

    with moto_server(port) as ep:
        typer.echo(f"simulator listening on {ep}")
        typer.echo(
            "use: " + " ".join(f"{k}={v}" for k, v in SIM_ENV.items()) + f" pathbreaker scan --endpoint-url {ep}"
        )
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            pass


@sim_app.command("verify-empty")
def sim_verify_empty(endpoint_url: Annotated[str, typer.Option()]) -> None:
    """Read-only check that nothing is left in the simulator."""
    from pathbreaker.sim import leftovers, sim_environment

    with sim_environment():
        left = leftovers(endpoint_url)
    typer.echo(json.dumps(left, indent=1) if left else "empty: nothing left")
    raise typer.Exit(1 if left else 0)


@app.command()
def demo(out: OutDir = Path("out/demo")) -> None:
    """Offline demo from committed plan JSON: scan, report, PR check (fail then pass), fix proof."""
    from pathbreaker import tfrun
    from pathbreaker.report.markdown import pr_comment

    root = tfrun.REPO_ROOT / "scenarios"
    typer.echo("1) Scan a Terraform plan (dev01: public EC2 -> role -> restricted bucket)")
    a, _ = load_any(root / "dev" / "dev01-public-ec2-to-s3" / "plan.json")
    _echo_paths(a)
    write_outputs(a, out / "scan", root / "dev" / "dev01-public-ec2-to-s3")
    base, _ = load_any(root / "pr" / "base" / "plan.json")
    for head in ("unsafe-public-app", "fixed-public-app"):
        h, _ = load_any(root / "pr" / head / "plan.json")
        d = diff_results(base, h)
        typer.echo(f"2) PR check base -> {head}: {d['verdict'].upper()} (new high-risk paths: {len(d['new_high'])})")
        (out / "pr" / head).mkdir(parents=True, exist_ok=True)
        (out / "pr" / head / "pr-comment.md").write_text(pr_comment(d, h))
    try:
        tfrun.terraform_bin()
    except tfrun.TerraformError:
        typer.echo("3) Fix proof skipped: no terraform binary (run `make tools`)")
    else:
        from pathbreaker.fixgen import choose_keys, pr_body, prove

        keys, targeted = choose_keys(a, None, 1)
        res = prove(root / "dev" / "dev01-public-ec2-to-s3", keys, a, targeted)
        (out / "fix").mkdir(parents=True, exist_ok=True)
        (out / "fix" / "pr-body.md").write_text(pr_body(res))
        for name, text in res.files.items():
            (out / "fix" / name).write_text(text)
        typer.echo(f"3) Fix proof: {res.checks} -> proven={res.proven}")
    typer.echo(f"open {out}/scan/report.html")


if __name__ == "__main__":
    app()

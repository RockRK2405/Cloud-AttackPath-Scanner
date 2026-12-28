"""Template-based Terraform fixes, proven by re-planning (DECISIONS D-010).

A fix is only reported as working after all of these pass on a copy of the Terraform directory:

1. ``terraform fmt -check`` and ``terraform validate``;
2. ``terraform plan`` succeeds (offline, placeholder credentials);
3. the graph is rebuilt from the new plan, every targeted path is gone, and no new path appears.

Nothing here applies, pushes or merges anything. ``pathbreaker fix`` writes the fix files and a
PR description; opening the PR is a separate, explicit step.

Templates only *add* files: new resources (explicit-deny policies, public access blocks) or
Terraform ``*_override.tf`` files that change one attribute of an existing resource. The
original files are never edited, so a reviewer sees exactly what changed.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pathbreaker import tfrun
from pathbreaker.core.analysis import analyse, diff_results
from pathbreaker.inputs.terraform import inventory_from_tf_json


def _ident(text: str) -> str:
    return "pb_" + hashlib.sha256(text.encode()).hexdigest()[:10]


def _hcl_str(s: str) -> str:
    """A safe HCL string literal (names come from the scanned config)."""
    return json.dumps(s).replace("${", "$${").replace("%{", "%%{")


def _comment(fix: dict[str, Any]) -> str:
    """One-line HCL comment; names are untrusted, so no newlines or control characters."""
    title = re.sub(r"[\x00-\x1f\x7f\u2028\u2029]", " ", str(fix["title"]))[:200]
    return f"# PathBreaker fix: {title}\n"


def _split_addr(addr: str) -> tuple[str, str]:
    t, n = addr.split(".", 1)
    if not re.fullmatch(r"aws_[a-z0-9_]+", t) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*", n):
        raise ValueError(f"unexpected Terraform address {addr!r}")
    return t, n


class Unsupported(Exception):
    """No template can express this fix; the caller prints written guidance instead."""


def render(fix: dict[str, Any]) -> dict[str, str]:
    """Return {filename: HCL} for one fix candidate (as produced by the analysis)."""
    t, p = fix.get("template"), fix.get("params", {})
    name = _ident(fix["key"])

    def block(rtype: str, rname: str, lines: list[str]) -> str:
        return _comment(fix) + f'resource "{rtype}" "{rname}" {{\n' + "".join(f"  {x}\n" for x in lines) + "}\n"

    if t == "iam_explicit_deny":
        kind = p["principal_kind"]
        ref = f"{p['principal_tf']}.name" if p.get("principal_tf") else _hcl_str(p["principal_name"])
        stmt = {"Sid": "PathBreakerDeny", "Effect": "Deny", "Action": sorted(p["actions"]), "Resource": p["resource"]}
        policy = json.dumps({"Version": "2012-10-17", "Statement": [stmt]}, sort_keys=True)
        attrs = {"name": _hcl_str("pathbreaker-deny-" + name[3:]), kind: ref, "policy": _hcl_str(policy)}
        lines = [f"{k:<6} = {v}" for k, v in attrs.items()]  # aligned the way terraform fmt aligns it
        return {f"pathbreaker_fix_{name}.tf": block(f"aws_iam_{kind}_policy", name, lines)}
    if t == "ec2_no_public_ip":
        if not p.get("instance_tf"):
            raise Unsupported("instance is not managed by this Terraform")
        rt, rn = _split_addr(p["instance_tf"])
        return {f"pathbreaker_fix_{name}_override.tf": block(rt, rn, ["associate_public_ip_address = false"])}
    if t == "lambda_url_iam_auth":
        if not p.get("url_tf"):
            raise Unsupported("function URL is not managed by this Terraform")
        rt, rn = _split_addr(p["url_tf"])
        return {f"pathbreaker_fix_{name}_override.tf": block(rt, rn, ['authorization_type = "AWS_IAM"'])}
    if t == "s3_block_public_access":
        flags = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")
        settings = [f"{f:<23} = true" for f in flags]
        if p.get("pab_tf"):
            rt, rn = _split_addr(p["pab_tf"])
            return {f"pathbreaker_fix_{name}_override.tf": block(rt, rn, settings)}
        bucket = f"{p['bucket_tf']}.id" if p.get("bucket_tf") else _hcl_str(p["bucket"])
        lines = [f"bucket                  = {bucket}", *settings]
        return {f"pathbreaker_fix_{name}.tf": block("aws_s3_bucket_public_access_block", name, lines)}
    raise Unsupported(fix.get("guidance") or "no template for this fix")


@dataclass
class FixResult:
    keys: list[str]
    files: dict[str, str] = field(default_factory=dict)
    unsupported: dict[str, str] = field(default_factory=dict)
    checks: dict[str, str] = field(default_factory=dict)
    targeted: list[str] = field(default_factory=list)
    still_present: list[str] = field(default_factory=list)
    new_paths: list[dict[str, Any]] = field(default_factory=list)
    before: dict[str, Any] = field(default_factory=dict)
    after: dict[str, Any] = field(default_factory=dict)

    @property
    def proven(self) -> bool:
        return (
            bool(self.files)
            and all(v == "ok" for v in self.checks.values())
            and not self.still_present
            and not self.new_paths
            and not self.unsupported
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "keys": self.keys,
            "files": self.files,
            "unsupported": self.unsupported,
            "checks": self.checks,
            "targeted_paths": self.targeted,
            "still_present": self.still_present,
            "new_paths": [p["id"] for p in self.new_paths],
            "proven": self.proven,
            "before_summary": self.before.get("summary"),
            "after_summary": self.after.get("summary"),
        }


def choose_keys(analysis: dict[str, Any], path_id: str | None, k: int) -> tuple[list[str], list[str]]:
    """(fix keys, targeted path ids). Prefer templated fixes; fall back to the top-k fix plan."""
    if path_id:
        path = next((p for p in analysis["paths"] if p["id"] == path_id), None)
        if path is None:
            raise ValueError(f"no path with id {path_id}")
        keys = sorted(path["fix_keys"], key=lambda key: analysis["fixes"][key].get("template") is None)
        return keys[:1], [path_id]
    plan = next((x for x in analysis["fix_plans"] if x["k"] == k), None)
    if plan is None:
        plan = analysis["fix_plans"][-1] if analysis["fix_plans"] else {"keys": [], "broken_paths": []}
    if not plan["keys"] and analysis["paths"]:
        # Fix plans target high-risk paths; with none, fix the highest-scoring path instead.
        top = max(analysis["paths"], key=lambda p: p["score"]["score"])
        return choose_keys(analysis, top["id"], k)
    return list(plan["keys"]), list(plan["broken_paths"])


def prove(
    tf_dir: Path,
    keys: list[str],
    before: dict[str, Any],
    targeted: list[str],
    workdir: Path | None = None,
    inject_provider: bool = True,
) -> FixResult:
    res = FixResult(keys=keys, before=before, targeted=targeted)
    for key in keys:
        try:
            res.files.update(render(before["fixes"][key]))
        except Unsupported as e:
            res.unsupported[key] = str(e)
    if not res.files:
        return res
    wd = workdir or Path(tempfile.mkdtemp(prefix="pathbreaker-fix-"))
    try:
        tfrun.prepare_workdir(tf_dir, "plan", workdir=wd, extra_files=res.files, inject_provider=inject_provider)
        tfrun.init(wd)
        tfrun.run(["fmt", "-no-color", *res.files], wd)  # format only our own files
        fmt = tfrun.run(["fmt", "-check", "-no-color", *res.files], wd, check=False)
        res.checks["fmt"] = "ok" if fmt.returncode == 0 else fmt.stdout.strip() or "failed"
        res.files = {f: (wd / f).read_text() for f in res.files}
        val = tfrun.validate(wd)
        res.checks["validate"] = "ok" if val.returncode == 0 else (val.stdout + val.stderr).strip()[-2000:]
        if res.checks["validate"] != "ok":
            return res
        try:
            tfrun.run(["plan", "-input=false", "-no-color", "-refresh=false", "-lock=false", "-out=pb.plan.bin"], wd)
            plan = json.loads(tfrun.run(["show", "-json", "pb.plan.bin"], wd).stdout)
            res.checks["plan"] = "ok"
        except tfrun.TerraformError as e:
            res.checks["plan"] = str(e)[-2000:]
            return res
        after = analyse(inventory_from_tf_json(plan, before.get("account_id") or tfrun.SIM_ACCOUNT_ID)).to_dict()
        res.after = after
        ids = {p["id"] for p in after["paths"]}
        res.still_present = [t for t in targeted if t in ids]
        res.new_paths = diff_results(before, after)["added"]
        res.checks["graph"] = "ok" if not res.still_present and not res.new_paths else "paths remain or appeared"
        return res
    finally:
        if workdir is None:
            shutil.rmtree(wd, ignore_errors=True)


def pr_body(res: FixResult) -> str:
    from pathbreaker.report.markdown import md

    b = res.before
    lines = [
        "## PathBreaker fix proposal",
        "",
        "This PR was generated from a template and **verified by re-planning**. It is not applied or merged "
        "automatically; please review it like any other change.",
        "",
        "### What changes",
    ]
    for key in res.keys:
        f = b["fixes"][key]
        lines.append(f"- {md(f['title'], 200)}: {md(f['guidance'], 300)}")
    lines += ["", "### Files", ""]
    lines += [f"- `{name}` (new file)" for name in sorted(res.files)]
    lines += ["", "### Proof", "", "| check | result |", "|---|---|"]
    for k, v in res.checks.items():
        lines.append(f"| {k} | {'✅ ok' if v == 'ok' else '❌ ' + md(v, 200)} |")
    paths = {p["id"]: p for p in b["paths"]}
    lines += ["", f"Paths removed ({len(res.targeted)}):", ""]
    for pid in res.targeted:
        p = paths.get(pid)
        if p:
            lines.append(f"- {md(pid)} score {p['score']['score']}: " + " → ".join(md(n, 80) for n in p["nodes"]))
    if res.after:
        lines += [
            "",
            f"High-risk paths before: {b['summary']['high']}, after: {res.after['summary']['high']}. "
            f"New paths introduced: {len(res.new_paths)}.",
        ]
    if res.unsupported:
        lines += ["", "### Needs a manual change", ""]
        lines += [f"- {md(b['fixes'][k]['title'], 200)}: {md(v, 300)}" for k, v in res.unsupported.items()]
    lines += ["", "<sub>Generated by PathBreaker. Fix decisions come from the rule engine, not an LLM.</sub>"]
    return "\n".join(lines) + "\n"

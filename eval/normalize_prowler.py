"""Prowler JSON-OCSF findings -> (category, PathBreaker node id) pairs.

Resource ids are mapped to node ids by name, using the inventory collected from the same
simulated deployment. Policy-level IAM findings (Prowler reports the policy) are mapped to every
principal that the policy is attached to, because PathBreaker reports principals.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from pathbreaker.core.model import Inventory

MAP = yaml.safe_load((Path(__file__).parent / "prowler_map.yaml").read_text())


def category(check_id: str) -> str | None:
    if check_id in MAP["exact_map"]:
        return str(MAP["exact_map"][check_id])
    for prefix, cat in MAP["prefix_map"].items():
        if check_id.startswith(prefix):
            return str(cat)
    return None


def _principals_with_policy(inv: Inventory, arn_or_name: str) -> list[str]:
    out = []
    for u in inv.users:
        names = {p.arn for p in u.policies if p.arn} | {p.name for p in u.policies}
        groups = [g for g in inv.groups if g.name in u.group_names]
        for g in groups:
            names |= {p.arn for p in g.policies if p.arn} | {p.name for p in g.policies}
        if arn_or_name in names:
            out.append(f"user:{u.name}")
    for r in inv.roles:
        if arn_or_name in ({p.arn for p in r.policies if p.arn} | {p.name for p in r.policies}):
            out.append(f"role:{r.name}")
    return out


def node_ids(uid: str, name: str, inv: Inventory) -> list[str]:
    if ":security-group/" in uid:
        sg = inv.security_group(uid.rsplit("/", 1)[-1])
        return [f"sg:{sg.name}"] if sg else []
    if ":instance/" in uid:
        iid = uid.rsplit("/", 1)[-1]
        return [f"ec2:{i.name}" for i in inv.instances if i.id == iid]
    if uid.startswith("arn:aws:s3:::"):
        return [f"s3:{uid.split(':::', 1)[1].split('/', 1)[0]}"]
    if ":function:" in uid:
        return [f"lambda:{uid.split(':function:', 1)[1].split(':', 1)[0]}"]
    if ":policy/" in uid:
        return _principals_with_policy(inv, uid)
    for kind in ("user", "role", "group"):
        marker = f":{kind}/"
        if marker in uid:
            principal = uid.split(marker, 1)[1].split("/")[-1]
            if kind == "group":
                return [f"user:{u.name}" for u in inv.users if principal in u.group_names]
            if name and name != principal:  # inline policy reported with the principal ARN
                return [f"{kind}:{principal}"]
            return [f"{kind}:{principal}"]
    return []


def normalise(ocsf_file: Path, inv: Inventory) -> dict[str, Any]:
    data = json.loads(ocsf_file.read_text()) if ocsf_file.exists() else []
    findings: set[tuple[str, str]] = set()
    informational: list[dict[str, str]] = []
    unmapped: list[dict[str, str]] = []
    for f in data:
        check = f["metadata"]["event_code"]
        if f.get("status_code") != "FAIL":
            continue
        res = (f.get("resources") or [{}])[0]
        uid, name = str(res.get("uid", "")), str(res.get("name", ""))
        if check in MAP.get("informational", []):
            informational.append({"check": check, "resource": uid})
            continue
        cat = category(check)
        if not cat:
            continue
        nodes = node_ids(uid, name, inv)
        if not nodes:
            unmapped.append({"check": check, "resource": uid, "name": name})
        for n in nodes:
            findings.add((cat, n))
    return {
        "findings": sorted(findings),
        "informational": informational,
        "unmapped": unmapped,
        "total_ocsf_findings": len(data),
    }

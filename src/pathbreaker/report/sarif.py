"""SARIF 2.1.0 export: one result per attack path and per misconfiguration.

Locations point at the Terraform file and line of the resource when a Terraform directory is
given (so GitHub code scanning can annotate the PR); otherwise they are logical locations.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

LEVEL = {"high": "error", "medium": "warning", "low": "note"}
_RES = re.compile(r'^\s*resource\s+"([^"]+)"\s+"([^"]+)"', re.M)


def tf_index(tf_dir: Path | None) -> dict[str, tuple[str, int]]:
    """Map ``type.name`` → (relative file, line)."""
    out: dict[str, tuple[str, int]] = {}
    if not tf_dir or not tf_dir.is_dir():
        return out
    for f in sorted(tf_dir.glob("*.tf")):
        text = f.read_text(errors="replace")
        for m in _RES.finditer(text):
            out[f"{m.group(1)}.{m.group(2)}"] = (f.name, text.count("\n", 0, m.start()) + 1)
    return out


def _location(node: str, analysis: dict[str, Any], idx: dict[str, tuple[str, int]], prefix: str) -> dict[str, Any]:
    tf = next((n.get("tf_address") for n in analysis["nodes"] if n["id"] == node), None)
    loc: dict[str, Any] = {"logicalLocations": [{"name": node, "kind": "resource"}]}
    if tf and tf in idx:
        file, line = idx[tf]
        loc["physicalLocation"] = {"artifactLocation": {"uri": f"{prefix}{file}"}, "region": {"startLine": line}}
    return loc


def to_sarif(analysis: dict[str, Any], tf_dir: Path | None = None, uri_prefix: str = "") -> dict[str, Any]:
    idx = tf_index(tf_dir)
    rules = [
        {
            "id": "PB-PATH",
            "name": "AttackPath",
            "shortDescription": {"text": "Attack path to a sensitive target"},
            "helpUri": "https://github.com/rockrk2405/cloud-attackpath-scanner/blob/main/docs/ARCHITECTURE.md",
        }
    ]
    cats = sorted({f["category"] for f in analysis["findings"]})
    rules += [
        {
            "id": f"PB-{c}",
            "name": c,
            "shortDescription": {"text": next(f["title"] for f in analysis["findings"] if f["category"] == c)},
        }
        for c in cats
    ]
    results = []
    for p in analysis["paths"]:
        steps = " → ".join(p["nodes"])
        entry = next((n for n in p["nodes"][1:] if not n.startswith(("data:", "admin"))), p["nodes"][0])
        results.append(
            {
                "ruleId": "PB-PATH",
                "level": LEVEL[p["score"]["band"]],
                "message": {"text": f"Attack path (score {p['score']['score']}, {p['confidence']}): {steps}"},
                "locations": [_location(entry, analysis, idx, uri_prefix)],
                "partialFingerprints": {"pathbreakerPath/v1": p["id"]},
                "properties": {"score": p["score"], "nodes": p["nodes"], "fix_keys": p["fix_keys"]},
            }
        )
    for f in analysis["findings"]:
        results.append(
            {
                "ruleId": f"PB-{f['category']}",
                "level": "warning",
                "message": {"text": f"{f['title']}: {f['resource']} ({'; '.join(f['evidence'])})"},
                "locations": [_location(f["resource"], analysis, idx, uri_prefix)],
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "PathBreaker",
                        "version": analysis["tool"]["version"],
                        "informationUri": "https://github.com/rockrk2405/cloud-attackpath-scanner",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }

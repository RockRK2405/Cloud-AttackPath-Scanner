"""Run the whole offline pipeline: inventory → graph → paths → scores → fixes → result dict."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

from pathbreaker import __version__
from pathbreaker.core.fixes import ChokePoint, FixPlan, choke_points, node_choke_points, select_fixes
from pathbreaker.core.graph import RULES, AttackGraph, build_graph
from pathbreaker.core.model import Inventory
from pathbreaker.core.paths import AttackPath, find_paths


@dataclass
class Analysis:
    inventory: Inventory
    graph: AttackGraph
    paths: list[AttackPath]
    fix_plans: list[FixPlan]
    chokes: list[ChokePoint]
    seconds: float

    def to_dict(self) -> dict[str, Any]:
        g = self.graph.graph
        nodes = [{"id": n, **{k: v for k, v in d.items()}} for n, d in g.nodes(data=True)]
        context = [{"src": a, "dst": b, "kind": "context"} for a, b, d in g.edges(data=True) if d.get("edge") is None]
        used_fix_keys = {k for p in self.paths for k in p.fix_keys()}
        return {
            "tool": {"name": "pathbreaker", "version": __version__},
            "source": self.inventory.source,
            "account_id": self.inventory.account_id,
            "region": self.inventory.region,
            "summary": {
                "paths": len(self.paths),
                "high": sum(1 for p in self.paths if p.score.band == "high"),
                "medium": sum(1 for p in self.paths if p.score.band == "medium"),
                "low": sum(1 for p in self.paths if p.score.band == "low"),
                "findings": len(self.graph.findings),
                "not_assessed": len(self.graph.gaps),
                "analysis_seconds": round(self.seconds, 3),
            },
            "nodes": nodes,
            "edges": [e.to_dict() for e in self.graph.edges],
            "context_edges": context,
            "paths": [p.to_dict() for p in self.paths],
            "findings": [f.to_dict() for f in self.graph.findings],
            "fixes": {k: v.to_dict() for k, v in sorted(self.graph.fixes.items()) if k in used_fix_keys},
            "fix_plans": [fp.to_dict() for fp in self.fix_plans],
            "choke_points": [c.to_dict() for c in self.chokes[:10]],
            "node_choke_points": node_choke_points(self.paths)[:10],
            "not_assessed": self.graph.gaps,
            "rules": RULES,
        }


def analyse(inv: Inventory, ks: tuple[int, ...] = (1, 3, 5)) -> Analysis:
    t0 = time.perf_counter()
    ag = build_graph(inv)
    paths = find_paths(ag)
    plans = [select_fixes(paths, ag.fixes, k) for k in ks]
    chokes = choke_points(paths)
    return Analysis(inv, ag, paths, plans, chokes, time.perf_counter() - t0)


def diff_results(base: dict[str, Any], head: dict[str, Any]) -> dict[str, Any]:
    """Compare two result dicts by path signature (ordered node list)."""
    b = {tuple(p["nodes"]): p for p in base["paths"]}
    h = {tuple(p["nodes"]): p for p in head["paths"]}
    added = [h[s] for s in h if s not in b]
    removed = [b[s] for s in b if s not in h]
    for lst in (added, removed):
        lst.sort(key=lambda p: -p["score"]["score"])
    new_high = [p for p in added if p["score"]["band"] == "high"]
    return {
        "added": added,
        "removed": removed,
        "unchanged": len(set(b) & set(h)),
        "new_high": new_high,
        "verdict": "fail" if new_high else "pass",
    }

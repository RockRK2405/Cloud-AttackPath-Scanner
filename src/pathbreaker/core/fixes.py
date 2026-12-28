"""Choke points and fix selection.

Problem: choose at most *k* fix candidates so that the total score of the high-risk paths they
break is as large as possible. A set of fixes breaks a path if, for some hop, every alternative
edge of that hop is removed by at least one chosen fix. Often one fix is enough (see
:meth:`AttackPath.fix_keys`); a principal with several independent ways to the next node needs
several fixes together. This generalises maximum coverage (NP-hard).

Algorithm:
* if ``C(n, k) ≤ EXACT_LIMIT`` every combination is checked → **optimal**;
* otherwise greedy: repeatedly take the fix that breaks the most remaining score, ties broken by
  progress on paths that need several fixes → **approximate**. When every path can be broken by
  a single fix this is plain max-coverage and greedy reaches ≥ (1 − 1/e) ≈ 63 % of the optimum;
  with multi-fix paths there is no such bound, so the report only says "approximate".

Ties are broken in favour of fixes that have a Terraform template, then by key, so results are
deterministic.
"""

from __future__ import annotations

import itertools
import math
from dataclasses import dataclass, field
from typing import Any

from pathbreaker.core.graph import FixCandidate
from pathbreaker.core.paths import AttackPath

EXACT_LIMIT = 200_000


@dataclass
class FixPlan:
    k: int
    keys: list[str]
    method: str  # "optimal" | "approximate (greedy)"
    broken_paths: list[str]
    broken_score: float
    total_high_score: float
    total_high_paths: int

    @property
    def pct_paths(self) -> float:
        return round(100 * len(self.broken_paths) / self.total_high_paths, 1) if self.total_high_paths else 0.0

    @property
    def pct_score(self) -> float:
        return round(100 * self.broken_score / self.total_high_score, 1) if self.total_high_score else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "k": self.k,
            "keys": self.keys,
            "method": self.method,
            "broken_paths": self.broken_paths,
            "broken_score": round(self.broken_score, 1),
            "total_high_score": round(self.total_high_score, 1),
            "total_high_paths": self.total_high_paths,
            "pct_paths": self.pct_paths,
            "pct_score": self.pct_score,
        }


@dataclass
class ChokePoint:
    key: str
    paths: list[str] = field(default_factory=list)
    score: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {"key": self.key, "paths": self.paths, "score": round(self.score, 1)}


def choke_points(paths: list[AttackPath], band: str = "high") -> list[ChokePoint]:
    cps: dict[str, ChokePoint] = {}
    for p in paths:
        if p.score.band != band:
            continue
        for k in p.fix_keys():
            cp = cps.setdefault(k, ChokePoint(k))
            cp.paths.append(p.id)
            cp.score += p.score.score
    return sorted(cps.values(), key=lambda c: (-c.score, -len(c.paths), c.key))


def node_choke_points(paths: list[AttackPath], band: str = "high") -> list[dict[str, Any]]:
    """Nodes (other than entries and targets) that the most high-risk score passes through."""
    agg: dict[str, list[float]] = {}
    for p in paths:
        if p.score.band != band:
            continue
        for n in p.nodes[1:-1]:
            agg.setdefault(n, []).append(p.score.score)
    rows = [{"node": n, "paths": len(v), "score": round(sum(v), 1)} for n, v in agg.items()]
    return sorted(rows, key=lambda r: (-float(r["score"]), str(r["node"])))


def select_fixes(paths: list[AttackPath], candidates: dict[str, FixCandidate], k: int, band: str = "high") -> FixPlan:
    high = [p for p in paths if p.score.band == band]
    total = sum(p.score.score for p in high)
    weights = [p.score.score for p in high]
    # For each path: its hops; for each hop: the fix-key set of every alternative edge. A hop with
    # an edge that no fix removes can never be broken, so it is left out.
    hops: list[list[list[frozenset[str]]]] = [
        [alts for alts in ([frozenset(e.fix_keys) for e in hop] for hop in p.alternatives) if all(alts)] for p in high
    ]
    keys = sorted(
        {key for path_hops in hops for alts in path_hops for edge in alts for key in edge},
        key=lambda c: (candidates[c].template is None if c in candidates else True, c),
    )

    def templated(combo: list[str] | tuple[str, ...]) -> int:
        return sum(1 for c in combo if c in candidates and candidates[c].template)

    def broken(chosen: set[str] | frozenset[str]) -> set[int]:
        return {i for i, path_hops in enumerate(hops) if any(all(edge & chosen for edge in alts) for alts in path_hops)}

    def score(idx: set[int]) -> float:
        return sum(weights[i] for i in idx)

    kk = min(k, len(keys))
    if kk == 0:
        return FixPlan(k, [], "optimal", [], 0.0, total, len(high))
    if math.comb(len(keys), kk) <= EXACT_LIMIT:
        best: tuple[str, ...] = ()
        best_v = (-1.0, -1)
        for combo in itertools.combinations(keys, kk):
            v = (score(broken(frozenset(combo))), templated(combo))
            if v > best_v:
                best, best_v = combo, v
        chosen = list(best)
        method = "optimal"
    else:
        chosen = []
        for _ in range(kk):
            done = broken(set(chosen))

            def gain(c: str, done: frozenset[int] = frozenset(done)) -> tuple[float, float, int]:
                trial = {*chosen, c}
                newly = score(broken(trial) - done)
                # progress towards paths that need several fixes: share of a hop's edges removed
                progress = sum(
                    weights[i] * max(sum(1 for edge in alts if edge & trial) / len(alts) for alts in hops[i])
                    for i in range(len(hops))
                    if i not in done and hops[i]
                )
                return (newly, progress, templated([c]))

            c = max((c for c in keys if c not in chosen), key=gain)
            if gain(c)[:2] == (0.0, 0.0):
                break
            chosen.append(c)
        method = "approximate (greedy)"
    # Drop fixes that add nothing, so the plan stays minimal.
    target = broken(set(chosen))
    for c in sorted(chosen, key=lambda c: (templated([c]), c)):
        if broken(set(chosen) - {c}) >= target:
            chosen.remove(c)
    useful = sorted(chosen, key=lambda c: (-score(broken({c})), c))
    return FixPlan(k, useful, method, sorted(high[i].id for i in target), score(target), total, len(high))

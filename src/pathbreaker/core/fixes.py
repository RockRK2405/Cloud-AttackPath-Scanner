"""Choke points and fix selection.

Problem: choose at most *k* fix candidates so that the total score of the high-risk paths they
break is as large as possible. A fix breaks a path if it removes every alternative edge of one
hop (see :meth:`AttackPath.fix_keys`). This is the maximum-coverage problem (NP-hard).

Algorithm:
* if ``C(n, k) ≤ EXACT_LIMIT`` every combination is checked → **optimal**;
* otherwise greedy: repeatedly take the fix that breaks the most remaining score. Greedy
  max-coverage is guaranteed to reach ≥ (1 − 1/e) ≈ 63 % of the optimum → **approximate**.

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
    covers: dict[str, set[int]] = {}
    for i, p in enumerate(high):
        for key in p.fix_keys():
            covers.setdefault(key, set()).add(i)
    keys = sorted(covers, key=lambda c: (candidates[c].template is None if c in candidates else True, c))
    weights = [p.score.score for p in high]

    def value(combo: tuple[str, ...]) -> tuple[float, int]:
        hit: set[int] = set().union(*(covers[c] for c in combo)) if combo else set()
        return sum(weights[i] for i in hit), sum(1 for c in combo if c in candidates and candidates[c].template)

    kk = min(k, len(keys))
    if kk == 0:
        return FixPlan(k, [], "optimal", [], 0.0, total, len(high))
    if math.comb(len(keys), kk) <= EXACT_LIMIT:
        best: tuple[str, ...] = ()
        best_v = (-1.0, -1)
        for combo in itertools.combinations(keys, kk):
            v = value(combo)
            if v > best_v:
                best, best_v = combo, v
        chosen = list(best)
        method = "optimal"
    else:
        chosen = []
        covered: set[int] = set()
        for _ in range(kk):

            def gain(c: str, done: frozenset[int] = frozenset(covered)) -> tuple[float, bool]:
                return (sum(weights[i] for i in covers[c] - done), bool(c in candidates and candidates[c].template))

            c = max((c for c in keys if c not in chosen), key=gain)
            if gain(c)[0] <= 0:
                break
            chosen.append(c)
            covered |= covers[c]
        method = "approximate (greedy, >= 63% of optimal)"
    # Drop fixes that add nothing (k larger than needed) so the plan stays minimal.
    useful: list[str] = []
    covered = set()
    for c in sorted(chosen, key=lambda c: -sum(weights[i] for i in covers[c])):
        if covers[c] - covered:
            useful.append(c)
            covered |= covers[c]
    broken = sorted(high[i].id for i in covered)
    return FixPlan(k, useful, method, broken, sum(weights[i] for i in covered), total, len(high))

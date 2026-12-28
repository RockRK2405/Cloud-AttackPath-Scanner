"""Enumerate attack paths from entry points to targets."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any

import networkx as nx

from pathbreaker.core.graph import AttackGraph, Edge
from pathbreaker.core.model import Confidence
from pathbreaker.core.scoring import ScoreBreakdown, score_path

MAX_HOPS = 6
PRIVILEGE_GAINING = {"can_assume", "can_escalate_to", "can_write", "runs_as"}
_PREFERENCE = {Confidence.CONFIRMED: 0, Confidence.POSSIBLE: 1}


@dataclass
class AttackPath:
    nodes: list[str]
    edges: list[Edge]  # chosen (most certain) edge per hop
    alternatives: list[list[Edge]]  # every parallel edge per hop, for evidence and fixes
    score: ScoreBreakdown

    @property
    def id(self) -> str:
        return hashlib.sha256("|".join(self.nodes).encode()).hexdigest()[:12]

    @property
    def confidence(self) -> Confidence:
        return (
            Confidence.POSSIBLE
            if any(e.confidence is Confidence.POSSIBLE for e in self.edges)
            else Confidence.CONFIRMED
        )

    @property
    def signature(self) -> tuple[str, ...]:
        return tuple(self.nodes)

    def fix_keys(self) -> set[str]:
        """A path breaks if every alternative edge of one hop is removed; a fix key that is on
        every alternative of a hop therefore breaks the path."""
        keys: set[str] = set()
        for alts in self.alternatives:
            common = set(alts[0].fix_keys)
            for e in alts[1:]:
                common &= set(e.fix_keys)
            keys |= common
        return keys

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "nodes": self.nodes,
            "confidence": self.confidence.value,
            "score": self.score.to_dict(),
            "edges": [e.to_dict() for e in self.edges],
            "alternatives": [[e.to_dict() for e in alts] for alts in self.alternatives],
            "fix_keys": sorted(self.fix_keys()),
        }


def _traversable(ag: AttackGraph) -> tuple[nx.DiGraph, dict[tuple[str, str], list[Edge]]]:
    parallel: dict[tuple[str, str], list[Edge]] = {}
    for e in ag.edges:
        parallel.setdefault((e.src, e.dst), []).append(e)
    for es in parallel.values():
        es.sort(key=lambda e: (_PREFERENCE[e.confidence], e.kind != "can_read", e.rule))
    dg = nx.DiGraph()
    dg.add_nodes_from(ag.graph.nodes(data=True))
    dg.add_edges_from(parallel)
    return dg, parallel


def _valid(nodes: list[str], hops: list[list[Edge]], ag: AttackGraph) -> list[list[Edge]] | None:
    kinds = ag.graph.nodes
    chosen: list[list[Edge]] = []
    for i, alts in enumerate(hops):
        if alts[0].kind == "stores":
            # sensitive data is reached only by reading the bucket/secret, not by writing to it
            alts_in = [e for e in hops[i - 1] if e.kind == "can_read"] if i else []
            if not alts_in:
                return None
            chosen[i - 1] = alts_in
        elif (
            i < len(hops) - 1
            and kinds[nodes[i + 1]].get("kind") in ("s3", "secret")
            and hops[i + 1][0].kind != "stores"
        ):
            # entering a bucket/secret mid-path only makes sense on the way to its data
            return None
        chosen.append(alts)
    if nodes[0] != "internet" and not any(alts[0].kind in PRIVILEGE_GAINING for alts in chosen):
        return None  # a user directly using its own permissions is a finding, not a path (D-008)
    return chosen


def find_paths(ag: AttackGraph, max_hops: int = MAX_HOPS) -> list[AttackPath]:
    dg, parallel = _traversable(ag)
    targets = set(ag.targets)
    out: list[AttackPath] = []
    for entry in ag.entry_points:
        if entry not in dg:
            continue
        reachable = nx.descendants(dg, entry) & targets
        if not reachable:
            continue
        for nodes in nx.all_simple_paths(dg, entry, reachable, cutoff=max_hops):
            if any(n in targets for n in nodes[1:-1]):
                continue
            hops = [parallel[(a, b)] for a, b in zip(nodes, nodes[1:], strict=False)]
            chosen = _valid(nodes, hops, ag)
            if chosen is None:
                continue
            edges = [alts[0] for alts in chosen]
            target = nodes[-1]
            target_kind = "admin" if target == "admin" else ag.graph.nodes[target].get("sensitivity", "confidential")
            attack_hops = sum(1 for e in edges if e.kind != "stores")
            possible = sum(1 for e in edges if e.confidence is Confidence.POSSIBLE)
            score = score_path("internet" if entry == "internet" else "user", target_kind, attack_hops, possible)
            out.append(AttackPath(nodes, edges, chosen, score))
    out.sort(key=lambda p: (-p.score.score, len(p.nodes), p.nodes))
    return out

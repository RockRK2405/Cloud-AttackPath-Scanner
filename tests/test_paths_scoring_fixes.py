from __future__ import annotations

import itertools

from conftest import ACCT, ADMIN, allow, bucket, inline, inventory, network, role, trust_arn, user

from pathbreaker.core import fixes as fixmod
from pathbreaker.core.analysis import analyse, diff_results
from pathbreaker.core.graph import FixCandidate, build_graph
from pathbreaker.core.paths import find_paths
from pathbreaker.core.scoring import band, score_path

ROLE_RO = role("web-role", inline("p", allow("s3:GetObject", "arn:aws:s3:::data/*")))


def paths(inv: object) -> list[list[str]]:
    return [p.nodes for p in find_paths(build_graph(inv))]  # type: ignore[arg-type]


# ---- scoring ---------------------------------------------------------------------------------


def test_scoring_worked_examples() -> None:
    assert score_path("internet", "restricted", 3, 0).score == 81.0
    assert score_path("user", "admin", 2, 0).score == 54.0
    assert score_path("user", "confidential", 2, 0).score == 43.2
    assert score_path("internet", "confidential", 1, 1).score == 56.0
    assert band(50) == "high" and band(49.9) == "medium" and band(25) == "medium" and band(24.9) == "low"


def test_scoring_breakdown_is_exposed() -> None:
    s = score_path("internet", "restricted", 3, 1).to_dict()
    assert set(s) >= {"exposure", "impact", "confidence", "length", "score", "band"}


# ---- paths -------------------------------------------------------------------------------------


def test_path_type_1_found() -> None:
    inv = inventory(**network(), roles=[ROLE_RO], buckets=[bucket("data")])
    assert paths(inv) == [["internet", "ec2:web", "role:web-role", "s3:data", "data:s3:data"]]


def test_non_sensitive_bucket_is_not_a_target() -> None:
    inv = inventory(**network(), roles=[ROLE_RO], buckets=[bucket("data", "internal")])
    assert paths(inv) == []


def test_user_reading_its_own_grant_is_not_an_attack_path() -> None:
    u = user("u", inline("p", allow("s3:GetObject", "arn:aws:s3:::data/*")))
    assert paths(inventory(users=[u], buckets=[bucket("data")])) == []


def test_write_access_does_not_reach_the_data() -> None:
    w = role("web-role", inline("p", allow("s3:PutObject", "arn:aws:s3:::data/*")))
    assert paths(inventory(**network(), roles=[w], buckets=[bucket("data")])) == []


def test_admin_users_are_not_entry_points() -> None:
    a = user("root-like", ADMIN)
    r = role("r", ADMIN, trust=trust_arn(a.arn))
    assert paths(inventory(users=[a], roles=[r])) == []


def test_assume_chain_and_max_hops() -> None:
    u = user("u", inline("p", allow("sts:AssumeRole")))
    chain = [
        role(
            f"r{i}",
            inline("p", allow("sts:AssumeRole")),
            trust=trust_arn(u.arn if i == 0 else f"arn:aws:iam::{ACCT}:role/r{i - 1}"),
        )
        for i in range(7)
    ]
    chain[-1] = role("r6", ADMIN, trust=trust_arn(f"arn:aws:iam::{ACCT}:role/r5"))
    inv = inventory(users=[u], roles=chain)
    assert paths(inv) == []  # 7 hops to admin exceeds MAX_HOPS = 6
    short = inventory(users=[u], roles=chain[:3] + [role("r3", ADMIN, trust=trust_arn(f"arn:aws:iam::{ACCT}:role/r2"))])
    assert paths(short) == [["user:u", "role:r0", "role:r1", "role:r2", "role:r3", "admin"]]


def test_paths_are_sorted_by_score() -> None:
    u = user("u", inline("p", allow("sts:AssumeRole")))
    inv = inventory(
        **network(), roles=[ROLE_RO, role("adm", ADMIN, trust=trust_arn(u.arn))], users=[u], buckets=[bucket("data")]
    )
    scores = [p.score.score for p in find_paths(build_graph(inv))]
    assert scores == sorted(scores, reverse=True) and len(scores) == 2


# ---- fixes --------------------------------------------------------------------------------------


def test_fix_plan_breaks_paths_and_reports_method() -> None:
    inv = inventory(**network(), roles=[ROLE_RO], buckets=[bucket("data")])
    a = analyse(inv)
    plan = a.fix_plans[0]
    assert plan.method == "optimal" and plan.pct_paths == 100.0 and len(plan.keys) == 1
    assert a.graph.fixes[plan.keys[0]].template is not None  # templated fixes win ties


class _E:
    def __init__(self, fix_keys: list[str]) -> None:
        self.fix_keys = fix_keys


class _MultiPath:
    """A path whose hops are given as lists of alternative edges (each a list of fix keys)."""

    def __init__(self, pid: str, hops: list[list[list[str]]]) -> None:
        self.id = pid
        self.alternatives = [[_E(keys) for keys in hop] for hop in hops]
        self.score = score_path("internet", "restricted", 1, 0)


def test_path_needing_two_fixes_is_broken_only_by_both() -> None:
    # one hop with two independent edges: either fix alone leaves the other edge
    ps = [_MultiPath("p", [[["a"], ["b"]]])]
    cands = {k: FixCandidate(k, "", "", None, {}, "") for k in "ab"}
    one = fixmod.select_fixes(ps, cands, 1)  # type: ignore[arg-type]
    two = fixmod.select_fixes(ps, cands, 2)  # type: ignore[arg-type]
    assert one.broken_paths == [] and one.pct_score == 0.0
    assert two.broken_paths == ["p"] and sorted(two.keys) == ["a", "b"] and two.method == "optimal"


def test_unfixable_hop_is_never_counted_as_broken() -> None:
    ps = [_MultiPath("p", [[["a"], []]])]  # the second edge has no fix
    cands = {"a": FixCandidate("a", "", "", None, {}, "")}
    plan = fixmod.select_fixes(ps, cands, 3)  # type: ignore[arg-type]
    assert plan.broken_paths == [] and plan.keys == []


def test_greedy_makes_progress_on_multi_fix_paths(monkeypatch: object) -> None:
    ps = [_MultiPath(f"p{i}", [[["a"], ["b"], ["c"]]]) for i in range(3)]
    cands = {k: FixCandidate(k, "", "", None, {}, "") for k in "abcdef"}
    monkeypatch.setattr(fixmod, "EXACT_LIMIT", 0)  # type: ignore[attr-defined]
    plan = fixmod.select_fixes(ps, cands, 3)  # type: ignore[arg-type]
    assert plan.method.startswith("approximate") and sorted(plan.keys) == ["a", "b", "c"]
    assert plan.pct_score == 100.0


def _synthetic(n_paths: int, keys_per_path: int) -> tuple[list[object], dict[str, FixCandidate]]:
    from dataclasses import dataclass

    @dataclass
    class P:
        id: str
        keys: set[str]
        score: object

        def fix_keys(self) -> set[str]:
            return self.keys

        @property
        def alternatives(self) -> list[list[object]]:  # one single-edge hop per key: any key breaks it
            return [[_E([k])] for k in sorted(self.keys)]

    out = []
    for i in range(n_paths):
        out.append(
            P(
                f"p{i}",
                {f"k{(i * 7 + j * 3) % 40}" for j in range(keys_per_path)},
                score_path("internet", "restricted", 1 + i % 4, 0),
            )
        )
    cands = {f"k{i}": FixCandidate(f"k{i}", "", "", None, {}, "") for i in range(40)}
    return out, cands


def test_exact_selection_matches_brute_force() -> None:
    ps, cands = _synthetic(12, 2)
    plan = fixmod.select_fixes(ps, cands, 3)  # type: ignore[arg-type]
    keys = sorted({k for p in ps for k in p.fix_keys()})  # type: ignore[attr-defined]
    best = max(
        sum(p.score.score for p in ps if p.fix_keys() & set(c))  # type: ignore[attr-defined]
        for c in itertools.combinations(keys, 3)
    )
    assert plan.method == "optimal" and round(plan.broken_score, 1) == round(best, 1)


def test_greedy_is_used_for_large_instances_and_meets_bound(monkeypatch: object) -> None:
    ps, cands = _synthetic(30, 3)
    monkeypatch.setattr(fixmod, "EXACT_LIMIT", 10)  # type: ignore[attr-defined]
    greedy = fixmod.select_fixes(ps, cands, 3)  # type: ignore[arg-type]
    monkeypatch.setattr(fixmod, "EXACT_LIMIT", 10**9)  # type: ignore[attr-defined]
    exact = fixmod.select_fixes(ps, cands, 3)  # type: ignore[arg-type]
    assert greedy.method.startswith("approximate") and exact.method == "optimal"
    assert greedy.broken_score >= (1 - 1 / 2.718281828) * exact.broken_score


def test_choke_points_rank_shared_fixes_first() -> None:
    u = user("u", inline("p", allow("sts:AssumeRole")))
    r = role("hub", inline("p", allow("s3:GetObject")), trust=trust_arn(u.arn))
    inv = inventory(users=[u], roles=[r], buckets=[bucket("a"), bucket("b")])
    a = analyse(inv)
    assert len(a.paths) == 2
    top = a.chokes[0]
    assert len(top.paths) == 2  # breaking user -> hub breaks both paths


# ---- diff ---------------------------------------------------------------------------------------


def test_diff_fails_only_on_new_high_paths() -> None:
    base = analyse(inventory(**network(route=False), roles=[ROLE_RO], buckets=[bucket("data")])).to_dict()
    head = analyse(inventory(**network(), roles=[ROLE_RO], buckets=[bucket("data")])).to_dict()
    d = diff_results(base, head)
    assert d["verdict"] == "fail" and len(d["added"]) == 1
    assert diff_results(head, base)["verdict"] == "pass"  # removing a path never fails
    medium = analyse(inventory(**network(), roles=[ROLE_RO], buckets=[bucket("data", "confidential")])).to_dict()
    assert diff_results(head, head)["verdict"] == "pass"
    assert medium["paths"][0]["score"]["band"] == "high"  # 1.0 * 0.8 * 0.81 = 64.8

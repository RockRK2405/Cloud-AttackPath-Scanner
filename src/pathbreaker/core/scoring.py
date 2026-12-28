"""Risk score for an attack path, with a visible breakdown.

    score = 100 × exposure × impact × confidence × length

    exposure   1.0 if the path starts at the internet, 0.6 if it starts at an IAM user
               (the attacker first needs that user's stolen credentials)
    impact     1.0 for account admin or restricted data, 0.8 for confidential data
    confidence 0.7 to the power of the number of "possible" edges
    length     0.9 to the power of (attack hops − 1); ``stores`` edges are not attack hops

    band       high ≥ 50, medium ≥ 25, low < 25

Worked examples (see tests/test_scoring.py):

* internet → instance → role → bucket → restricted data: 3 hops, all confirmed
  → 100 × 1.0 × 1.0 × 1.0 × 0.9² = 81 (high)
* user → role → admin, confirmed: 100 × 0.6 × 1.0 × 1.0 × 0.9 = 54 (high)
* user → role → bucket → confidential data: 100 × 0.6 × 0.8 × 1.0 × 0.9 = 43.2 (medium)
* internet → public bucket → confidential data, possible: 100 × 1 × 0.8 × 0.7 × 1 = 56 (high)

The weights are deliberately simple and documented, not tuned; they rank paths, they do not
estimate a probability.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass

EXPOSURE = {"internet": 1.0, "user": 0.6}
IMPACT = {"admin": 1.0, "restricted": 1.0, "confidential": 0.8}
POSSIBLE_FACTOR = 0.7
HOP_FACTOR = 0.9
HIGH, MEDIUM = 50.0, 25.0


@dataclass(frozen=True)
class ScoreBreakdown:
    exposure: float
    impact: float
    confidence: float
    length: float
    score: float
    band: str
    hops: int
    possible_edges: int
    entry_kind: str
    target_kind: str

    def to_dict(self) -> dict[str, float | str | int]:
        return asdict(self)


def band(score: float) -> str:
    if score >= HIGH:
        return "high"
    if score >= MEDIUM:
        return "medium"
    return "low"


def score_path(entry_kind: str, target_kind: str, hops: int, possible_edges: int) -> ScoreBreakdown:
    exposure = EXPOSURE[entry_kind]
    impact = IMPACT[target_kind]
    confidence = POSSIBLE_FACTOR**possible_edges
    length = HOP_FACTOR ** max(hops - 1, 0)
    score = round(100 * exposure * impact * confidence * length, 1)
    return ScoreBreakdown(
        exposure,
        impact,
        round(confidence, 4),
        round(length, 4),
        score,
        band(score),
        hops,
        possible_edges,
        entry_kind,
        target_kind,
    )

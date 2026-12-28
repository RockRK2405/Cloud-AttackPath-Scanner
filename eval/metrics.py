"""Matching and metrics exactly as defined in docs/EVALUATION.md (same code for every tool)."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any


def prf(tp: int, fp: int, fn: int) -> dict[str, Any]:
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": None if p is None else round(p, 3),
        "recall": None if r is None else round(r, 3),
    }


def match_paths(expected: list[dict[str, Any]], reported: list[dict[str, Any]]) -> dict[str, Any]:
    """Ordered node list must be identical; each expected path matches at most once."""
    remaining = [tuple(e["nodes"]) for e in expected]
    tp, fp, conf_agree, conf_total, matched = 0, 0, 0, 0, []
    for r in reported:
        sig = tuple(r["nodes"])
        if sig in remaining:
            remaining.remove(sig)
            tp += 1
            matched.append(list(sig))
            exp = next(e for e in expected if tuple(e["nodes"]) == sig)
            if "expected_confidence" in exp:
                conf_total += 1
                conf_agree += int(exp["expected_confidence"] == r.get("confidence"))
        else:
            fp += 1
    return {
        **prf(tp, fp, len(remaining)),
        "missed": [list(m) for m in remaining],
        "false_positives": [r["nodes"] for r in reported if list(r["nodes"]) not in matched],
        "confidence_agree": conf_agree,
        "confidence_labelled": conf_total,
    }


def match_findings(expected: Iterable[tuple[str, str]], reported: Iterable[tuple[str, str]]) -> dict[str, Any]:
    exp, rep = set(expected), set(reported)
    return {
        **prf(len(exp & rep), len(rep - exp), len(exp - rep)),
        "missed": sorted(exp - rep),
        "false_positives": sorted(rep - exp),
    }


def add(totals: dict[str, int], m: dict[str, Any]) -> None:
    for k in ("tp", "fp", "fn"):
        totals[k] = totals.get(k, 0) + m[k]

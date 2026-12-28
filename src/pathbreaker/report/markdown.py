"""Markdown for PR comments and fix-PR bodies.

Resource names in a pull request are attacker-controlled. :func:`md` neutralises Markdown and
HTML so a name cannot inject links, images, HTML, @-mentions or break the table layout.
"""

from __future__ import annotations

import re
from typing import Any

_SPECIAL = re.compile(r"([\\`*_{}\[\]()#+\-.!|~>])")
MARKER = "<!-- pathbreaker-pr-check -->"


def md(text: object, limit: int = 300) -> str:
    s = str(text).replace("\r", " ").replace("\n", " ")
    if len(s) > limit:
        s = s[: limit - 1] + "…"
    s = re.sub(r"(?i)(https?|ftp)://", lambda m: m.group(1) + ":\u200b//", s)  # no autolinks
    s = re.sub(r"(?i)\bwww\.", "www\u200b.", s)
    s = s.replace("@", "@\u200b")  # no mentions or e-mail autolinks
    s = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    s = _SPECIAL.sub(r"\\\1", s)
    return s


def _path_line(p: dict[str, Any]) -> str:
    return " → ".join(md(n, 80) for n in p["nodes"])


def _evidence(p: dict[str, Any], limit: int = 6) -> list[str]:
    out = []
    for alts in p["alternatives"]:
        e = alts[0]
        ev = "; ".join(md(x, 160) for x in e["evidence"][:3])
        more = f" (+{len(alts) - 1} alternative)" if len(alts) > 1 else ""
        out.append(
            f"  - **{md(e['rule'])}** {md(e['src'], 80)} → {md(e['dst'], 80)} \\[{e['confidence']}\\]{more}: {ev}"
        )
    return out[:limit]


def pr_comment(diff: dict[str, Any], head: dict[str, Any], artifact_note: str = "") -> str:
    verdict = diff["verdict"]
    icon = "❌" if verdict == "fail" else "✅"
    lines = [MARKER, f"## {icon} PathBreaker PR check: {verdict.upper()}", ""]
    if diff["new_high"]:
        lines.append(
            f"This change opens **{len(diff['new_high'])} new high-risk attack path(s)**. "
            "The check fails only on new high-risk paths."
        )
    elif diff["added"]:
        lines.append(f"This change adds {len(diff['added'])} lower-risk path(s); no new high-risk path.")
    else:
        lines.append("No new attack paths.")
    lines.append("")
    for title, items in (("New paths", diff["added"]), ("Removed paths", diff["removed"])):
        if not items:
            continue
        lines += [f"### {title}", "", "| score | band | confidence | path |", "|---:|---|---|---|"]
        for p in items:
            lines.append(f"| {p['score']['score']} | {p['score']['band']} | {p['confidence']} | {_path_line(p)} |")
        lines.append("")
    for p in diff["new_high"][:5]:
        lines += [f"<details><summary>Evidence for {md(p['id'])}</summary>", "", *_evidence(p), ""]
        fixes = [head["fixes"][k] for k in p["fix_keys"] if k in head["fixes"]]
        if fixes:
            lines.append("  Fixes that break it:")
            lines += [f"  - {md(f['title'], 200)}" for f in fixes[:4]]
        lines += ["", "</details>", ""]
    if head.get("not_assessed"):
        lines.append(
            f"⚠️ {len(head['not_assessed'])} item(s) could not be fully assessed from the plan "
            "(unknown until apply); related steps are marked *possible*."
        )
    if artifact_note:
        lines += ["", md(artifact_note, 500)]
    lines += ["", "<sub>Read-only analysis of `terraform plan` JSON. No AWS credentials were used.</sub>"]
    return "\n".join(lines) + "\n"

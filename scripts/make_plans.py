"""Regenerate scenarios/**/plan.json with offline Terraform plans (no AWS credentials)."""

from __future__ import annotations

import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from pathbreaker import tfrun

ROOT = Path(__file__).resolve().parents[1] / "scenarios"


def one(d: Path) -> str:
    doc = tfrun.plan_json(d)
    # Drop fields that change on every run so committed plans are stable.
    doc.pop("timestamp", None)
    (d / "plan.json").write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    return str(d.relative_to(ROOT))


def main() -> None:
    only = sys.argv[1:]
    dirs = sorted(p.parent for p in ROOT.rglob("main.tf") if not only or any(o in str(p) for o in only))
    with ThreadPoolExecutor(max_workers=4) as ex:
        for name in ex.map(one, dirs):
            print("planned", name)


if __name__ == "__main__":
    main()

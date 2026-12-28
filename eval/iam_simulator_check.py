"""Cross-check PathBreaker's IAM edges against AWS's own policy simulator (real account only).

NOT run in this repository: it needs a real AWS account, and moto does not implement
`iam:SimulatePrincipalPolicy`. `SimulatePrincipalPolicy` evaluates policies and changes nothing.
The script goes through AccountGuard (refuses accounts outside PATHBREAKER_ALLOWED_ACCOUNTS and
the root user) and builds a client that can call that one operation and nothing else.

    PATHBREAKER_ALLOWED_ACCOUNTS=<lab account> python eval/iam_simulator_check.py scan-output/analysis.json

For each `can_assume` / IAM edge whose evidence names an action and a resource ARN it asks the
simulator whether the source principal's identity policies allow it. The simulator does not apply
the target role's trust policy or SCPs outside an organization, so a disagreement is a lead to
investigate, not automatically a PathBreaker bug.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

from pathbreaker.inputs.aws.guard import RETRY, AccountGuard

ACTION_RE = re.compile(r"allows (\S+:\S+) on (arn:aws:\S+)")


def main(path: str) -> int:
    scan: dict[str, Any] = json.loads(Path(path).read_text())
    guard = AccountGuard()
    if scan.get("account_id") != guard.account_id:
        print("scan is for a different account; stopping")
        return 2
    simulate = guard.session.client("iam", config=RETRY).simulate_principal_policy  # the only call made
    arns = {n["id"]: n.get("arn") for n in scan["nodes"]}
    disagree = checked = 0
    for e in scan["edges"]:
        src_arn = arns.get(e["src"])
        for ev in e.get("evidence", []):
            m = ACTION_RE.search(ev)
            if not (src_arn and m and (":user/" in src_arn or ":role/" in src_arn) and "*" not in m.group(1)):
                continue
            action, res = m.group(1), m.group(2)
            r = simulate(PolicySourceArn=src_arn, ActionNames=[action], ResourceArns=[res])
            aws = r["EvaluationResults"][0]["EvalDecision"] == "allowed"
            checked += 1
            if not aws and e["confidence"] == "confirmed":
                disagree += 1
                print(f"DISAGREE {src_arn} {action} {res}: simulator denies, PathBreaker says confirmed")
    print(f"{checked} checked, {disagree} disagreement(s)")
    return 1 if disagree else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))

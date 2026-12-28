"""Fail if tracked (or staged) files contain things that must never be committed.

Checks: Terraform state / binary plans / tfvars, AWS access keys and secret keys, private keys,
and 12-digit AWS account ids other than the documented placeholders.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ALLOWED_ACCOUNTS = {"123456789012", "000000000000", "111111111111", "210987654321", "999999999999"}
BAD_NAMES = re.compile(r"(\.tfstate(\.backup)?$|\.tfplan$|\.plan\.bin$|\.tfvars$|(^|/)\.env$|\.pem$|credentials$)")
PATTERNS = {
    "AWS access key id": re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    "AWS secret key": re.compile(r"aws_secret_access_key\s*[=:]\s*['\"]?[A-Za-z0-9/+]{40}"),
    "private key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
}
ACCOUNT = re.compile(r"(?:arn:aws[a-z-]*:[a-z0-9-]*:[a-z0-9-]*:|account[_ ]?id[\"']?\s*[:=]\s*[\"']?)(\d{12})\b", re.I)
SKIP_SUFFIX = (".zip", ".png", ".svg")


def tracked() -> list[str]:
    out = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard"],  # noqa: S607
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return [line for line in out.splitlines() if line]


def main() -> int:
    problems = []
    for name in tracked():
        if BAD_NAMES.search(name):
            problems.append(f"{name}: file type must not be committed")
            continue
        path = ROOT / name
        if name.endswith(SKIP_SUFFIX) or not path.is_file() or name == "scripts/check_repo_hygiene.py":
            continue
        text = path.read_text(errors="replace")
        for label, rx in PATTERNS.items():
            if rx.search(text):
                problems.append(f"{name}: looks like it contains a {label}")
        for m in ACCOUNT.finditer(text):
            if m.group(1) not in ALLOWED_ACCOUNTS:
                problems.append(f"{name}: account id {m.group(1)} is not a documented placeholder")
                break
    for p in problems:
        print("HYGIENE:", p)
    print(f"hygiene: {'FAILED' if problems else 'ok'} ({len(tracked())} files checked)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

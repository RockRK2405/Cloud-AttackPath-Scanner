"""Parsing IAM policy JSON into :class:`PolicyDocument` and wildcard matching."""

from __future__ import annotations

import json
import re
from functools import lru_cache
from typing import Any

from pathbreaker.core.model import PolicyDocument, Statement


class PolicyParseError(ValueError):
    pass


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]


def _principal_block(value: Any) -> dict[str, list[str]] | None:
    if value is None:
        return None
    if value == "*":
        return {"*": ["*"]}
    if isinstance(value, dict):
        return {str(k): _as_list(v) for k, v in value.items()}
    raise PolicyParseError(f"unsupported principal block: {value!r}")


def _conditions(value: Any) -> dict[str, dict[str, list[str]]]:
    if not value:
        return {}
    if not isinstance(value, dict):
        raise PolicyParseError("Condition must be an object")
    out: dict[str, dict[str, list[str]]] = {}
    for op, kv in value.items():
        if not isinstance(kv, dict):
            raise PolicyParseError(f"Condition operator {op} must map keys to values")
        out[str(op)] = {
            str(k): [str(x).lower() if isinstance(x, bool) else str(x) for x in (v if isinstance(v, list) else [v])]
            for k, v in kv.items()
        }
    return out


def parse_policy(doc: str | dict[str, Any]) -> PolicyDocument:
    """Parse a policy given as JSON text (possibly URL-encoded by IAM) or as a dict."""
    if isinstance(doc, str):
        text = doc
        if text.startswith("%7B") or text.startswith("%7b"):
            from urllib.parse import unquote

            text = unquote(text)
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise PolicyParseError(f"invalid policy JSON: {exc}") from exc
    else:
        data = doc
    if not isinstance(data, dict):
        raise PolicyParseError("policy must be a JSON object")
    raw_statements = data.get("Statement", [])
    if isinstance(raw_statements, dict):
        raw_statements = [raw_statements]
    statements: list[Statement] = []
    for i, st in enumerate(raw_statements):
        if not isinstance(st, dict):
            raise PolicyParseError("each Statement must be an object")
        effect = st.get("Effect")
        if effect not in ("Allow", "Deny"):
            raise PolicyParseError(f"statement {i}: Effect must be Allow or Deny")
        statements.append(
            Statement(
                sid=st.get("Sid") or None,
                effect=effect,
                actions=_as_list(st["Action"]) if "Action" in st else None,
                not_actions=_as_list(st["NotAction"]) if "NotAction" in st else None,
                resources=_as_list(st["Resource"]) if "Resource" in st else None,
                not_resources=_as_list(st["NotResource"]) if "NotResource" in st else None,
                principals=_principal_block(st.get("Principal")),
                not_principals=_principal_block(st.get("NotPrincipal")),
                conditions=_conditions(st.get("Condition")),
                index=i,
            )
        )
    return PolicyDocument(statements=statements, raw=data)


def try_parse_policy(doc: str | dict[str, Any] | None) -> PolicyDocument | None:
    if doc is None or doc == "":
        return None
    try:
        return parse_policy(doc)
    except PolicyParseError:
        return None


@lru_cache(maxsize=4096)
def _compile(pattern: str, case_insensitive: bool) -> re.Pattern[str]:
    out = []
    for ch in pattern:
        if ch == "*":
            out.append(".*")
        elif ch == "?":
            out.append(".")
        else:
            out.append(re.escape(ch))
    return re.compile("^" + "".join(out) + "$", re.IGNORECASE if case_insensitive else 0)


def wildcard_match(pattern: str, value: str, case_insensitive: bool = False) -> bool:
    """IAM-style glob: ``*`` matches any sequence, ``?`` any single character."""
    return _compile(pattern, case_insensitive).match(value) is not None


def action_matches(pattern: str, action: str) -> bool:
    return wildcard_match(pattern, action, case_insensitive=True)


def describe_statement(policy_name: str, st: Statement) -> str:
    label = f"Sid {st.sid}" if st.sid else f"statement #{st.index + 1}"
    return f"{policy_name} ({label})"

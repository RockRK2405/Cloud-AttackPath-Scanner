"""Safety rails for every AWS call: account allowlist and read-only clients.

* :class:`AccountGuard` asks STS who we are and refuses to continue unless the account id is in
  ``PATHBREAKER_ALLOWED_ACCOUNTS`` (comma-separated). It re-checks every time a client is made,
  so credentials that change mid-run (e.g. a different profile) are caught too.
* :class:`ReadOnlyClient` wraps a boto3 client and only lets ``describe_*``, ``get_*``,
  ``list_*`` and paginators through; anything else raises before a request is sent.
"""

from __future__ import annotations

import os
import re
from typing import Any

import boto3
from botocore.config import Config

READ_ONLY = re.compile(r"^(describe|get|list)_[a-z0-9_]+$")
RETRY = Config(retries={"mode": "adaptive", "max_attempts": 10}, user_agent_extra="pathbreaker-readonly")


class GuardError(RuntimeError):
    pass


class WriteBlocked(GuardError):
    pass


class ReadOnlyClient:
    def __init__(self, client: Any, service: str) -> None:
        self._client = client
        self.service = service

    def __getattr__(self, name: str) -> Any:
        if name in ("get_paginator", "can_paginate", "meta", "exceptions"):
            return getattr(self._client, name)
        if not READ_ONLY.match(name):
            raise WriteBlocked(f"{self.service}.{name} is not a read-only call; PathBreaker never modifies AWS")
        return getattr(self._client, name)

    def paginate(self, op: str, key: str, **kw: Any) -> list[Any]:
        if not READ_ONLY.match(op):
            raise WriteBlocked(f"{self.service}.{op} is not a read-only call")
        out: list[Any] = []
        if self._client.can_paginate(op):
            for page in self._client.get_paginator(op).paginate(**kw):
                out.extend(page.get(key, []))
        else:
            out.extend(getattr(self._client, op)(**kw).get(key, []))
        return out


def allowed_accounts() -> set[str]:
    raw = os.environ.get("PATHBREAKER_ALLOWED_ACCOUNTS", "")
    return {a.strip() for a in raw.split(",") if a.strip()}


class AccountGuard:
    def __init__(
        self, session: boto3.Session | None = None, endpoint_url: str | None = None, region: str | None = None
    ) -> None:
        self.session = session or boto3.Session(region_name=region or os.environ.get("AWS_REGION", "us-east-1"))
        self.endpoint_url = endpoint_url
        self.region = self.session.region_name or "us-east-1"
        self.account_id = self.check()

    def check(self) -> str:
        allow = allowed_accounts()
        if not allow:
            raise GuardError("PATHBREAKER_ALLOWED_ACCOUNTS is empty; refusing to touch any AWS account")
        sts = self.session.client("sts", endpoint_url=self.endpoint_url, config=RETRY)
        ident = sts.get_caller_identity()
        acct = str(ident["Account"])
        if acct not in allow:
            raise GuardError(f"account {acct} is not in PATHBREAKER_ALLOWED_ACCOUNTS; stopping")
        if ident.get("Arn", "").endswith(":root"):
            raise GuardError("refusing to run as the account root user")
        return acct

    def client(self, service: str) -> ReadOnlyClient:
        if self.check() != self.account_id:
            raise GuardError("caller account changed during the run; stopping")
        client: Any = self.session.client(service, endpoint_url=self.endpoint_url, config=RETRY)  # type: ignore[call-overload]  # service is a runtime string
        if self.endpoint_url and service == "s3control":
            # S3 Control puts the account id in the host name (<account>.s3-control...). A local
            # simulator has no such host names, so strip the prefix again before sending.
            prefix = f"//{self.account_id}."

            def _strip(request: Any, **_: Any) -> None:
                request.url = request.url.replace(prefix, "//", 1)

            client.meta.events.register_first("before-send.s3-control", _strip)
        return ReadOnlyClient(client, service)

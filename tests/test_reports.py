"""Reports must survive hostile resource names (Terraform in a fork PR is attacker-controlled)."""

from __future__ import annotations

import json
import re

from conftest import allow, bucket, inline, inventory, network, role

from pathbreaker.core.analysis import analyse, diff_results
from pathbreaker.report.html import render_html, safe_json
from pathbreaker.report.markdown import md, pr_comment
from pathbreaker.report.sarif import to_sarif

EVIL = "</script><script>alert(1)</script><img src=x onerror=alert(2)>@admin [x](https://evil.example) |"


def hostile_analysis() -> dict:  # type: ignore[type-arg]
    r = role("web-role", inline("p", allow("s3:GetObject", "arn:aws:s3:::data/*")))
    inv = inventory(**network(), roles=[r], buckets=[bucket("data")])
    inv.instances[0].name = EVIL
    inv.instances[0].tags = {"Name": EVIL, "x": EVIL}
    return analyse(inv).to_dict()


def test_html_data_block_cannot_be_closed() -> None:
    html = render_html(hostile_analysis())
    block = re.search(r'<script type="application/json" id="pb-data">(.*?)</script>', html, re.S)
    assert block is not None
    data = block.group(1)
    assert "<" not in data and ">" not in data  # escaped as \u003c / \u003e
    assert json.loads(data)["paths"][0]["nodes"][1] == f"ec2:{EVIL}"  # but the value round-trips
    # outside the JSON block, the hostile string never appears raw
    assert EVIL not in html.replace(data, "")
    assert html.count("<script") == 3  # json block + cytoscape + app


def test_html_uses_text_content_and_strict_csp() -> None:
    html = render_html(hostile_analysis())
    assert "innerHTML" not in html.split("<script>", 2)[-1]  # the app script
    csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', html)
    assert (
        csp
        and "default-src &#x27;none&#x27;" in csp.group(1)
        and "unsafe-inline" not in csp.group(1).split("script-src")[1].split(";")[0]
    )


def test_safe_json_escapes_line_separators() -> None:
    assert safe_json({"a": "x\u2028y</"}) == '{"a": "x\\u2028y\\u003c/"}'


def test_markdown_neutralises_links_html_mentions_and_tables() -> None:
    out = md(EVIL)
    assert "<" not in out and ">" not in out
    assert "](" not in out.replace("\\](", "") and "@admin" not in out and "https://" not in out
    assert "|" not in out.replace("\\|", "")


def test_pr_comment_with_hostile_names() -> None:
    a = hostile_analysis()
    empty = analyse(inventory()).to_dict()
    text = pr_comment(diff_results(empty, a), a)
    assert "FAIL" in text and "<script" not in text and "<img" not in text and "@admin" not in text


def test_sarif_shape() -> None:
    s = to_sarif(hostile_analysis())
    assert s["version"] == "2.1.0"
    res = s["runs"][0]["results"]
    assert res[0]["ruleId"] == "PB-PATH" and res[0]["level"] == "error"
    ids = {r["id"] for r in s["runs"][0]["tool"]["driver"]["rules"]}
    assert {r["ruleId"] for r in res} <= ids


def test_every_edge_endpoint_is_an_exported_node() -> None:
    a = hostile_analysis()
    ids = {n["id"] for n in a["nodes"]}
    ends = {x for e in a["edges"] + a["context_edges"] for x in (e["src"], e["dst"])}
    assert ends <= ids and len(ids) == len(a["nodes"])

from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlsplit

import pytest

from test.unit.conftest import JsonReply, page_of

FENCE = re.compile(r"<untrusted-data-[0-9a-f]+>(.*?)</untrusted-data-[0-9a-f]+>")


def test_note_last_modified_prints_the_date_not_the_sdk_wrapper(tools, fake_platform):
    fake_platform.route(r"/assets/domain/show/[^/]+/notes$", JsonReply(page_of([{
        "id": 7,
        "note": "Example note",
        "note_type": "domain",
        "note_id": 1,
        "title": "Example title",
        "author": {"id": 1, "name": "Example Author"},
        "last_modified": "2026-10-01T00:00:00Z",
    }])))

    out = tools["manage_asset_notes"](asset_type="domain", asset_id=1, action="list")

    assert "(by Example Author, 2026-10-01 00:00:00+00:00)" in FENCE.sub(r"\1", out)
    assert "oneof_schema" not in out
    assert "actual_instance" not in out


def test_note_title_and_body_are_cut_to_80_characters(tools, fake_platform):
    fake_platform.route(r"/assets/domain/show/[^/]+/notes$", JsonReply(page_of([{
        "id": 7, "note": "b" * 200, "note_type": "domain", "note_id": 1, "title": "t" * 200,
        "author": {"id": 1, "name": "Example Author"}, "last_modified": "2026-10-01T00:00:00Z",
    }])))

    out = tools["manage_asset_notes"](asset_type="domain", asset_id=1, action="list")

    assert FENCE.findall(out)[:2] == ["t" * 80, "b" * 80]


@pytest.mark.parametrize(("tool_name", "item"), [
    ("manage_asset_notes", {
        "id": 7, "note": "Example note", "note_type": "domain", "note_id": 1, "title": "Example title",
        "author": {"id": 1, "name": "Example Author"}, "last_modified": "2026-10-01T00:00:00Z",
    }),
    ("manage_asset_custom_property", {
        "id": 7, "key": "owner", "value": "example", "modelType": "domain", "modelId": 1, "isPreset": False,
    }),
])
def test_list_action_says_where_the_page_sits_in_a_longer_list(tool_name, item, tools, fake_platform):
    reply = page_of([item])
    reply["meta"]["pagination"]["total"] = 45
    fake_platform.route(r"/assets/domain/show/[^/]+/", JsonReply(reply))

    out = tools[tool_name](asset_type="domain", asset_id=1, action="list")

    assert out.splitlines()[-1] == "Page 1 of 2 (30 per page). More: call again with page=2."


@pytest.mark.parametrize("tool_name", ["manage_asset_notes", "manage_asset_custom_property"])
def test_list_action_caps_page_size_at_30(tool_name, tools, fake_platform):
    fake_platform.route(r"/assets/domain/show/[^/]+/", JsonReply(page_of([])))

    tools[tool_name](asset_type="domain", asset_id=1, action="list", page_size=100)

    assert ("pageSize", "30.0") in parse_qsl(urlsplit(fake_platform.requested_urls[0]).query)

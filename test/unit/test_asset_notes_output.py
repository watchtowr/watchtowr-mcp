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


def service_account_note(author: dict) -> dict:
    return {
        "id": 7, "note": "Example note", "note_type": "domain", "note_id": 1, "title": "Example title",
        "author": author, "last_modified": "",
    }


# A note that a service account wrote has no user. The domain list of older Platform versions also leaves out the name.
@pytest.mark.parametrize(("author", "printed_author"), [
    ({"id": None, "name": "Example Account"}, "Example Account"),
    ({"id": None, "name": None}, "Unknown"),
    ({"id": None}, "Unknown"),
], ids=["named", "null name", "missing name"])
def test_list_action_prints_a_note_that_a_service_account_wrote(author, printed_author, tools, fake_platform):
    fake_platform.route(r"/assets/domain/show/[^/]+/notes$", JsonReply(page_of([service_account_note(author)])))

    out = tools["manage_asset_notes"](asset_type="domain", asset_id=1, action="list")

    assert f'[ID: 7] "Example title" - Example note (by {printed_author}, N/A)' in FENCE.sub(r"\1", out)


@pytest.mark.parametrize(("arguments", "status", "confirmation"), [
    ({"action": "create"}, 201, "✓ Note created for domain #1 (ID: 7)"),
    ({"action": "update", "note_id": 7}, 200, "✓ Note updated for domain #1 (ID: 7)"),
], ids=["create", "update"])
def test_write_with_a_service_account_key_reports_success(arguments, status, confirmation, tools, fake_platform):
    reply = JsonReply({"data": service_account_note({"id": None, "name": "Example Account"})}, status)
    fake_platform.route(r"/assets/domain/show/[^/]+/note(/7)?$", reply)

    out = tools["manage_asset_notes"](asset_type="domain", asset_id=1, note="Example note", **arguments)

    assert out.startswith(confirmation)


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

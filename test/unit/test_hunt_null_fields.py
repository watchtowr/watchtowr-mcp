from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
import urllib3
from fastmcp.exceptions import ToolError
from watchtowr_api_sdk.api.domains_api import DomainsApi
from watchtowr_api_sdk.configuration import Configuration
from watchtowr_api_sdk.rest import RESTResponse

import watchtowr_mcp_server.client as client_module
from watchtowr_mcp_server.client import SecureApiClient
from test.unit.test_sdk_compat import PAGINATION_META, _hunt_detail_payload, _hunt_payload


@pytest.fixture
def platform_response_body(monkeypatch):
    body: dict = {}

    def return_canned_response(*args, **kwargs):
        return RESTResponse(urllib3.HTTPResponse(
            body=json.dumps(body).encode(),
            status=200,
            headers={"content-type": "application/json"},
            preload_content=True,
        ))

    monkeypatch.delenv("MCP_TRANSPORT", raising=False)
    configuration = Configuration()
    configuration.host = "https://offline.invalid"
    api_client = SecureApiClient(configuration)
    monkeypatch.setattr(api_client, "call_api", return_canned_response)
    monkeypatch.setattr(client_module, "_api_client", api_client)
    return body


def test_list_recent_hunts_returns_a_hunt_with_null_hunt_request_type(tools, platform_response_body):
    platform_response_body.update({
        "data": [{**_hunt_payload("Misconfig"), "id": 43}, _hunt_payload(None)],
        "meta": PAGINATION_META,
    })

    output = tools["list_recent_hunts"]()

    assert "[ID:42] Example hunt - completed (bespoke) " in output
    assert "[ID:43] Example hunt - completed (bespoke, Misconfig) " in output
    assert "None" not in output


def test_get_hunt_details_returns_a_hunt_with_null_hunt_request_type(tools, platform_response_body):
    platform_response_body.update({"data": _hunt_detail_payload(None)})

    output = tools["get_hunt_details"](hunt_id=42)

    assert output.startswith("Hunt #42\nTitle: Example hunt\n")
    assert "Request Type:" not in output
    assert "None" not in output


def test_engine_settings_update_sends_only_passed_settings(tools, monkeypatch):
    sent = []
    monkeypatch.setattr(client_module, "_api_client", object())

    def get(*a, **k):
        raise AssertionError("update must not call the GET")

    def update(self, id, update_client_engine_settings_dto):
        sent.append(update_client_engine_settings_dto)
        return SimpleNamespace(data=update_client_engine_settings_dto)

    monkeypatch.setattr(DomainsApi, "get_asset_domain_engine_settings", get)
    monkeypatch.setattr(DomainsApi, "update_asset_domain_engine_settings", update)

    output = tools["manage_engine_settings"](asset_type="domain", asset_id=1, action="update", adversary_sight_enabled=False)

    assert sent[0].to_dict() == {"adversarySightEnabled": False}
    assert "Changed: Adversary Sight, DNS Bruteforcing. On a domain or subdomain these also apply to its subdomains and linked IPs." in output


def test_engine_settings_update_reports_cascaded_dependents(tools, monkeypatch):
    monkeypatch.setattr(client_module, "_api_client", object())
    monkeypatch.setattr(
        DomainsApi,
        "update_asset_domain_engine_settings",
        lambda self, id, update_client_engine_settings_dto: SimpleNamespace(data=update_client_engine_settings_dto),
    )

    def run(**settings):
        return tools["manage_engine_settings"](asset_type="domain", asset_id=1, action="update", **settings)

    assert "Changed: Automated Red Teaming, Intrusive HTTP Checks." in run(automated_red_teaming_enabled=False)
    assert "Changed: Adversary Sight." in run(adversary_sight_enabled=True)


def test_engine_settings_update_without_settings_errors_and_calls_no_api(tools, monkeypatch):
    monkeypatch.setattr(client_module, "_api_client", object())

    def fail(*a, **k):
        raise AssertionError("no API call expected")

    monkeypatch.setattr(DomainsApi, "get_asset_domain_engine_settings", fail)
    monkeypatch.setattr(DomainsApi, "update_asset_domain_engine_settings", fail)

    with pytest.raises(ToolError, match="at least one engine setting"):
        tools["manage_engine_settings"](asset_type="domain", asset_id=1, action="update")

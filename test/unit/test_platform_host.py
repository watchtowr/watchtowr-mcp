import pytest
from fastmcp.exceptions import ToolError

import watchtowr_mcp_server.client as client_module

REFUSAL = (
    "WATCHTOWR_PLATFORM_HOST must be the https URL of your watchTowr Platform, for example "
    "https://your-tenant.your-region.client.watchtowr.io. The server sends your API key to it, "
    "so plain http is accepted only for localhost, a *.localhost name, a Kubernetes service name or "
    "another name without a dot, such as a Docker Compose service."
)


@pytest.fixture
def api_client_for(monkeypatch):
    def build(platform_host: str):
        monkeypatch.setenv("WATCHTOWR_API_KEY", "test-key")
        monkeypatch.setenv("WATCHTOWR_PLATFORM_HOST", platform_host)
        monkeypatch.setattr(client_module, "_api_client", None)
        return client_module.get_api_client()

    return build


@pytest.mark.parametrize(
    "platform_host",
    [
        "https://tenant.region.client.watchtowr.io",
        "HTTPS://tenant.region.client.watchtowr.io",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://[::1]:3000",
        "http://platform.localhost:3001",
        "http://api.platform.svc:8000",
        "http://api.platform.svc.cluster.local:8000",
        "http://platform-api:8000",
    ],
)
def test_accepted_platform_host_gets_the_api_key(api_client_for, platform_host):
    api_client = api_client_for(platform_host)

    assert api_client.configuration.host == platform_host
    assert api_client.configuration.access_token == "test-key"


@pytest.mark.parametrize(
    "platform_host",
    [
        "",
        "http://tenant.region.client.watchtowr.io",
        "HTTP://tenant.region.client.watchtowr.io",
        "tenant.region.client.watchtowr.io",
        "http://localhost.evil.example",
        "http://127.0.0.1.evil.example",
        "http://2130706433",
        "http://0x08080808",
        "http://evil.example\\.localhost",
        "http://evil.example\\x.svc",
        "http://10.0.0.5:8000",
        "https://user:secret@tenant.region.client.watchtowr.io",
        "http://[::1",
        "ftp://tenant.region.client.watchtowr.io",
    ],
)
def test_refused_platform_host_never_gets_the_api_key(api_client_for, platform_host):
    with pytest.raises(ToolError) as refusal:
        api_client_for(platform_host)

    assert str(refusal.value) == REFUSAL

"""Environment selection: client endpoints and OAuth token URLs (no network)."""

import pytest

from ssl_provenance_sdk import (
    PRODUCTION,
    PRODUCTION_OAUTH_TOKEN_URL,
    SANDBOX,
    SANDBOX_OAUTH_TOKEN_URL,
    PROVENANCE_API_URL,
    Environment,
    ProvenanceClient,
    get_access_token,
    refresh_access_token,
)

from test_oauth import RESPONSE, FakeResponse, FakeSession


def test_production_is_the_default():
    for client in (ProvenanceClient(), ProvenanceClient("production")):
        assert client.environment == PRODUCTION
        assert client.api_endpoint == "https://mss.ssl.com"
        assert client.oauth_token_url == PRODUCTION_OAUTH_TOKEN_URL


def test_sandbox():
    client = ProvenanceClient("sandbox")
    assert client.environment == SANDBOX
    assert client.api_endpoint == PROVENANCE_API_URL == "https://mss.ssl.com"
    assert client.oauth_token_url == SANDBOX_OAUTH_TOKEN_URL


def test_names_are_case_insensitive():
    assert ProvenanceClient(" Production ").environment == PRODUCTION
    assert ProvenanceClient("SANDBOX").environment == SANDBOX


def test_unknown_environment():
    with pytest.raises(ValueError, match="staging"):
        ProvenanceClient("staging")
    with pytest.raises(ValueError):
        ProvenanceClient().set_environment("staging")


def test_trust_anchors_keyword_still_works():
    assert ProvenanceClient(trust_anchors="PEM").trust_anchors == "PEM"
    assert ProvenanceClient("production", trust_anchors="PEM").trust_anchors == "PEM"


def test_overrides_and_set_environment():
    client = (
        ProvenanceClient("production")
        .set_api_endpoint("https://api.example/")
        .set_oauth_token_url("https://oauth.example/token")
    )
    assert client.environment == PRODUCTION
    assert client.api_endpoint == "https://api.example"
    assert client.oauth_token_url == "https://oauth.example/token"

    # Switching environment replaces every override.
    client.set_environment("sandbox")
    assert client.api_endpoint == SANDBOX.api_endpoint
    assert client.oauth_token_url == SANDBOX_OAUTH_TOKEN_URL


def test_custom_environment():
    env = Environment("onprem", "https://api.internal/", "https://oauth.internal/token")
    client = ProvenanceClient(env)
    assert client.environment is env
    assert client.api_endpoint == "https://api.internal"
    assert client.oauth_token_url == "https://oauth.internal/token"


def test_oauth_uses_environment_token_url():
    session = FakeSession(FakeResponse(200, RESPONSE))
    get_access_token("u", "p", "c", "s", session=session)
    get_access_token("u", "p", "c", "s", environment="sandbox", session=session)
    refresh_access_token("r", "c", "s", environment=SANDBOX, session=session)
    # An explicit token_url wins over the environment.
    get_access_token("u", "p", "c", "s", "https://oauth.test/t", environment="sandbox", session=session)
    assert [url for url, _ in session.calls] == [
        PRODUCTION_OAUTH_TOKEN_URL,
        SANDBOX_OAUTH_TOKEN_URL,
        SANDBOX_OAUTH_TOKEN_URL,
        "https://oauth.test/t",
    ]


def test_oauth_unknown_environment():
    with pytest.raises(ValueError):
        get_access_token("u", "p", "c", "s", environment="staging", session=FakeSession(None))


def test_tsa_settings_are_gone():
    # Timestamps come from the Provenance API's signHash route; the SDK has
    # no timestamp authority to configure.
    client = ProvenanceClient()
    for name in ("set_tsa_url", "set_tsa_token", "tsa_url", "set_csc_endpoint"):
        assert not hasattr(client, name)
    assert not hasattr(client.new_request(), "set_tsa_token")
    with pytest.raises(TypeError):
        ProvenanceClient(tsa_token="t")

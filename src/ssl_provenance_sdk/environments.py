"""SSL.com environments: the endpoints a client and the OAuth helpers use.

``"production"`` (the default) signs with production credentials;
``"sandbox"`` is for testing. Credentials and access tokens are issued per
environment and don't work in the other one.

Both environments sign through the SSL.com Provenance API
(:data:`PROVENANCE_API_URL`), whose ``/v1/c2pa/credentials/*`` and
``/v1/c2pa/signatures/signHash`` routes relay to the CSC API matching the
access token and return an RFC 3161 timestamp token with every signature.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Union

#: SSL.com Provenance API base URL, shared by both environments.
PROVENANCE_API_URL = "https://mss-stg.ssl.com"
#: SSL.com sandbox OAuth2 token endpoint.
SANDBOX_OAUTH_TOKEN_URL = "https://oauth-sandbox.ssl.com/oauth2/token"
#: SSL.com production OAuth2 token endpoint.
PRODUCTION_OAUTH_TOKEN_URL = "https://login.ssl.com/oauth2/token"


@dataclass(frozen=True)
class Environment:
    """A named set of endpoints."""

    name: str
    #: SSL.com Provenance API base URL (credentials and hash signing).
    api_endpoint: str
    oauth_token_url: str


SANDBOX = Environment(
    name="sandbox",
    api_endpoint=PROVENANCE_API_URL,
    oauth_token_url=SANDBOX_OAUTH_TOKEN_URL,
)

PRODUCTION = Environment(
    name="production",
    api_endpoint=PROVENANCE_API_URL,
    oauth_token_url=PRODUCTION_OAUTH_TOKEN_URL,
)

_BUILT_IN = {env.name: env for env in (SANDBOX, PRODUCTION)}

EnvironmentLike = Union[str, Environment]


def resolve_environment(environment: EnvironmentLike) -> Environment:
    """Return the :class:`Environment` for a name (case-insensitive) or the
    environment itself. Raises :class:`ValueError` for an unknown name."""
    if isinstance(environment, Environment):
        return environment
    if isinstance(environment, str):
        env = _BUILT_IN.get(environment.strip().lower())
        if env is not None:
            return env
    raise ValueError(
        f"unknown environment {environment!r}; expected one of "
        f"{', '.join(repr(name) for name in _BUILT_IN)} or an Environment"
    )

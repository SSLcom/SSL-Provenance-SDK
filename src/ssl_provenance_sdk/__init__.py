"""SSL.com Provenance SDK: sign assets with C2PA manifests using eSigner
credentials through the SSL.com Provenance API.

The Python SDK counterpart of the SSL.com Provenance API (HTTP).
"""

from .ai_disclosure import TRAINED_ALGORITHMIC_MEDIA, AiDisclosure
from .client import ProvenanceClient, SignRequest
from .ssl_provenance_api import CredentialInfo, SslProvenanceApi, SignedHashes
from .environments import (
    PRODUCTION,
    PRODUCTION_OAUTH_TOKEN_URL,
    PROVENANCE_API_URL,
    SANDBOX,
    SANDBOX_OAUTH_TOKEN_URL,
    Environment,
)
from .errors import (
    AiDisclosureUnsupportedError,
    C2paSigningError,
    CawgUnsupportedError,
    SslProvenanceApiError,
    InvalidAiDisclosureError,
    InvalidCawgRoleError,
    InvalidCustomAssertionError,
    InvalidParentIngredientError,
    InvalidProcessingActionError,
    MissingCredentialIdError,
    NoCredentialError,
    OAuthError,
    ProvenanceError,
    TrustListDownloadError,
    UnsupportedMediaTypeError,
)
from .manifest import ASSET_HASH_KEY
from .processing import (
    COMPOSITE_WITH_TRAINED_ALGORITHMIC_MEDIA,
    DIGITAL_SOURCE_TYPES,
    PROCESSING_ACTIONS,
    ProcessingAction,
)
from .media import SUPPORTED_MIME_TYPES
from .oauth import (
    AccessToken,
    get_access_token,
    refresh_access_token,
    request_access_token,
)
from .trust import C2PA_TRUST_LIST_URL, C2PA_TSA_TRUST_LIST_URL, download_trust_anchors

__version__ = "1.0.0"

__all__ = [
    "ProvenanceClient",
    "SignRequest",
    "AiDisclosure",
    "TRAINED_ALGORITHMIC_MEDIA",
    "SslProvenanceApi",
    "CredentialInfo",
    "SignedHashes",
    "SUPPORTED_MIME_TYPES",
    "AccessToken",
    "get_access_token",
    "refresh_access_token",
    "request_access_token",
    "PROVENANCE_API_URL",
    "SANDBOX_OAUTH_TOKEN_URL",
    "PRODUCTION_OAUTH_TOKEN_URL",
    "Environment",
    "SANDBOX",
    "PRODUCTION",
    "download_trust_anchors",
    "C2PA_TRUST_LIST_URL",
    "C2PA_TSA_TRUST_LIST_URL",
    "ProvenanceError",
    "MissingCredentialIdError",
    "InvalidCawgRoleError",
    "InvalidCustomAssertionError",
    "InvalidAiDisclosureError",
    "InvalidParentIngredientError",
    "InvalidProcessingActionError",
    "PROCESSING_ACTIONS",
    "ProcessingAction",
    "DIGITAL_SOURCE_TYPES",
    "COMPOSITE_WITH_TRAINED_ALGORITHMIC_MEDIA",
    "ASSET_HASH_KEY",
    "AiDisclosureUnsupportedError",
    "UnsupportedMediaTypeError",
    "CawgUnsupportedError",
    "SslProvenanceApiError",
    "NoCredentialError",
    "OAuthError",
    "C2paSigningError",
    "TrustListDownloadError",
]

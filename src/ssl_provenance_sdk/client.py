"""Setter-style SDK for embedding C2PA manifests signed through the SSL.com
Provenance API.

:class:`ProvenanceClient` holds configuration shared by many signing
operations (environment endpoints, trust anchors); :class:`SignRequest` holds
the inputs for one signing operation.

=========================  ===========================================
Input                      SDK setter
=========================  ===========================================
``Authorization``          :meth:`SignRequest.set_access_token`
``C2PA-Certificate-Id``    :meth:`SignRequest.set_c2pa_certificate_id`
``Content-Type``           :meth:`SignRequest.set_content_type`
``CAWG-Certificate-Id``    :meth:`SignRequest.set_cawg_certificate_id`
``CAWG-Role``              :meth:`SignRequest.add_cawg_role`
``C2PA-Custom-Assertion``  :meth:`SignRequest.add_custom_assertion` (+ variants)
``ai_disclosure``          :meth:`SignRequest.set_ai_disclosure`
parent ingredient          :meth:`SignRequest.set_parent_asset` / :meth:`SignRequest.set_parent_manifest`
processing actions         :meth:`SignRequest.add_processing_action` (+ ``digital_source_type``)
request body               :meth:`SignRequest.set_asset` (bytes)
environment                :class:`ProvenanceClient` / :meth:`~ProvenanceClient.set_environment`
Provenance API endpoint    :meth:`ProvenanceClient.set_api_endpoint`
=========================  ===========================================

Credentials are read and hashes signed through the Provenance API's
``/v1/c2pa/credentials/*`` and ``/v1/c2pa/signatures/signHash`` routes.
``signHash`` returns an RFC 3161 timestamp token with every signature; the SDK
embeds it as the signature's ``sigTst2`` and never contacts a timestamp
authority itself.

The asset goes in as ``bytes`` and the result comes back as ``bytes``: the
signed asset with the manifest embedded or, for ``application/pdf``, the
sidecar C2PA manifest (``application/c2pa``).
"""

from __future__ import annotations

import base64
import copy
import datetime
import hashlib
import io
import json
import logging
from dataclasses import dataclass, replace
from typing import Any, BinaryIO, Iterable, List, Mapping, Optional, Sequence, Union

import c2pa
import requests

from . import _native, cose
from .ai_disclosure import AiDisclosure
from .assertions import (
    normalize_custom_assertions,
    parse_cawg_roles,
    parse_encoded_custom_assertions,
)
from .ssl_provenance_api import SslProvenanceApi
from .environments import Environment, EnvironmentLike, resolve_environment
from .errors import (
    C2paSigningError,
    AiDisclosureUnsupportedError,
    CawgUnsupportedError,
    SslProvenanceApiError,
    InvalidCawgRoleError,
    InvalidParentIngredientError,
    MissingCredentialIdError,
    NoCredentialError,
    ProvenanceError,
    UnsupportedMediaTypeError,
)
from .manifest import (
    MANIFEST_JSON,
    MANIFEST_JSON_EDIT,
    OPENED_INGREDIENT_ID,
    ai_generated_manifest,
    build_c2pa_settings_json,
    derived_manifest,
    manifest_definition,
    parent_ingredient_json,
)
from .media import (
    PDF_MIME_TYPE,
    SIDECAR_MIME_TYPE,
    c2pa_format,
    is_supported,
    normalize_content_type,
    wrap_jxl_codestream,
)
from .oauth import AccessToken
from .processing import ProcessingAction
from .signer import CAWG_X509_SIG_TYPE, SslProvenanceSigner

logger = logging.getLogger(__name__)


class ProvenanceClient:
    """Service-level configuration shared by many signing operations.

    ``environment`` (``"production"``, the default, or ``"sandbox"``, or an
    :class:`~ssl_provenance_sdk.environments.Environment`) sets the
    Provenance API and OAuth token endpoints. Every value has a built-in
    default and is set only through the constructor and setters; nothing is
    read from environment variables. Setters return the client, so calls can
    be chained::

        client = ProvenanceClient("production").set_trust_anchors(anchors)
    """

    def __init__(
        self,
        environment: EnvironmentLike = "production",
        trust_anchors: Optional[str] = None,
    ) -> None:
        self.set_environment(environment)
        self._timeout: Optional[float] = 60
        self._session: Optional[requests.Session] = None
        self._trust_anchors: Optional[str] = None
        self.set_trust_anchors(trust_anchors)

    # -- configuration setters ------------------------------------------------

    def set_environment(self, environment: EnvironmentLike) -> "ProvenanceClient":
        """Switch to ``environment`` (a name, case-insensitive, or an
        :class:`~ssl_provenance_sdk.environments.Environment`), replacing the
        Provenance API and OAuth endpoints, including any you overrode. Raises
        :class:`ValueError` for an unknown name."""
        env = resolve_environment(environment)
        self._environment = env
        self._api_endpoint = env.api_endpoint.rstrip("/")
        self._oauth_token_url = env.oauth_token_url
        return self

    def set_api_endpoint(self, endpoint: str) -> "ProvenanceClient":
        """SSL.com Provenance API base URL (default: the environment's,
        ``https://mss.ssl.com``). Credentials are read and hashes signed
        through its ``/v1/c2pa/credentials/*`` and
        ``/v1/c2pa/signatures/signHash`` routes."""
        self._api_endpoint = endpoint.rstrip("/")
        return self

    def set_oauth_token_url(self, url: str) -> "ProvenanceClient":
        """OAuth2 token endpoint (default: the environment's). Pass
        :attr:`oauth_token_url` to
        :func:`~ssl_provenance_sdk.oauth.get_access_token` as ``token_url``."""
        self._oauth_token_url = url
        return self

    def set_trust_anchors(self, pem_bundle: Optional[str]) -> "ProvenanceClient":
        """In-memory PEM bundle of trust anchors (typically the C2PA trust list
        and C2PA TSA trust list, concatenated) used to validate certificate
        chains already present in incoming assets. Also accepted as
        ``ProvenanceClient(trust_anchors=...)``.

        Signing never downloads trust lists: get the bundle once with
        :func:`download_trust_anchors`, keep the string in memory and pass the
        same string to every client. ``None`` (the default) leaves certificate trust
        unconfigured."""
        self._trust_anchors = pem_bundle or None
        return self

    def set_timeout(self, seconds: Optional[float]) -> "ProvenanceClient":
        """Timeout for Provenance API calls, in seconds (default 60)."""
        self._timeout = seconds
        return self

    def set_session(self, session: requests.Session) -> "ProvenanceClient":
        """``requests`` session used for Provenance API calls
        (proxies, retries, custom CA bundles...)."""
        self._session = session
        return self

    # -- read-only views --------------------------------------------------------

    @property
    def environment(self) -> Environment:
        """The environment last selected; endpoint overrides don't change it."""
        return self._environment

    @property
    def oauth_token_url(self) -> str:
        return self._oauth_token_url

    @property
    def api_endpoint(self) -> str:
        return self._api_endpoint

    @property
    def trust_anchors(self) -> Optional[str]:
        return self._trust_anchors

    def c2pa_settings_json(self) -> str:
        """c2pa settings (trust anchors, EKUs, created-assertion labels) applied
        to every signing operation."""
        return build_c2pa_settings_json(self._trust_anchors)

    # -- signing ---------------------------------------------------------------------

    def new_request(self) -> "SignRequest":
        """Start a :class:`SignRequest` bound to this client."""
        return SignRequest(self)

    def sign(self, request: "SignRequest") -> bytes:
        """Embed a C2PA manifest into the request's asset.

        Returns:
            The signed asset bytes, with the manifest embedded. For
            ``application/pdf`` the PDF is not modified; the sidecar C2PA
            manifest bytes (``application/c2pa``) are returned instead.

        Raises:
            ProvenanceError: a subclass naming the failure.
        """
        plan = request.validate()
        credential_id = plan.credential_id
        content_type = plan.content_type
        cawg_credential_id = plan.cawg_credential_id
        cawg_roles = plan.cawg_roles
        custom_assertions = plan.custom_assertions
        ai_disclosure = plan.ai_disclosure
        asset = plan.asset

        if custom_assertions:
            logger.info(
                "adding %d custom assertion(s): %s",
                len(custom_assertions),
                ", ".join(a["label"] for a in custom_assertions),
            )

        # Parent checks are local, so they run before any network call. The
        # parent is read and embedded here; only the claim's hash is sent to
        # the Provenance API.
        settings_json = self.c2pa_settings_json()
        parent = plan.parent
        if parent is not None:
            parent = _prepare_parent(settings_json, parent)
            _check_no_own_manifest(settings_json, content_type, asset)

        session = self._session or requests.Session()
        api = SslProvenanceApi(request.access_token or "", self._api_endpoint, session, self._timeout)

        # Fetch certificate chain + signing algorithm.
        try:
            info = api.get_credential_info(credential_id)
        except SslProvenanceApiError as e:
            raise NoCredentialError(str(e)) from e

        signer = SslProvenanceSigner(api, credential_id, info.certs, info.signature_algorithm)

        # Build the identity-assertion signer for the requested CAWG
        # credential, reusing the claim signer when it names the same one.
        cawg_signer: Optional[SslProvenanceSigner] = None
        if cawg_credential_id is not None:
            if cawg_credential_id != credential_id:
                try:
                    cawg_info = api.get_credential_info(cawg_credential_id)
                except SslProvenanceApiError as e:
                    raise NoCredentialError(str(e)) from e
                cawg_signer = SslProvenanceSigner(
                    api, cawg_credential_id, cawg_info.certs, cawg_info.signature_algorithm
                )
            else:
                cawg_signer = signer
            logger.info(
                "CAWG identity assertion enabled (credential: %s)",
                cawg_signer.credential_id,
            )

        try:
            if content_type == PDF_MIME_TYPE:
                return _sign_pdf_sidecar(
                    settings_json,
                    signer,
                    asset,
                    custom_assertions,
                    ai_disclosure,
                    parent,
                )

            return _sign_embedded(
                settings_json,
                signer,
                cawg_signer,
                cawg_roles,
                content_type,
                asset,
                custom_assertions,
                ai_disclosure,
                parent,
            )
        except c2pa.C2paError as e:
            cause = _signing_cause(signer, cawg_signer)
            logger.error("Signing failed: %s", cause or e)
            if isinstance(cause, ProvenanceError):
                raise cause from e
            raise C2paSigningError(str(cause or e)) from e


@dataclass(frozen=True)
class _Parent:
    """The parent ingredient of a derived asset: the original asset, or its
    separately preserved manifest store (``format`` ``application/c2pa``).

    ``actions`` are the processing actions as C2PA action maps. For a manifest
    store, :func:`_prepare_parent` fills ``ingredient`` with the ingredient
    definition that carries the store."""

    data: bytes
    format: str
    title: str
    actions: List[dict]
    title_given: bool = True
    ingredient: Optional[dict] = None
    #: SHA-256 of the original asset file as supplied (``None`` for a store).
    asset_sha256: Optional[bytes] = None

    @property
    def is_manifest(self) -> bool:
        return self.format == SIDECAR_MIME_TYPE


#: Resource identifier of a parent manifest store inside the builder.
_PARENT_MANIFEST_RESOURCE = "parent-manifest.c2pa"

#: Hard-binding checks that fail for a manifest store read on its own: they
#: hash the original asset, which isn't supplied with a preserved manifest.
_HARD_BINDING_MISMATCHES = frozenset(
    {
        "assertion.dataHash.mismatch",
        "assertion.bmffHash.mismatch",
        "assertion.boxesHash.mismatch",
        "assertion.collectionHash.mismatch",
    }
)


def _is_manifest_not_found(error: BaseException) -> bool:
    """c2pa's answer for a readable asset that simply has no manifest, as
    opposed to one it can't parse."""
    return "ManifestNotFound" in type(error).__name__ or str(error).startswith(
        ("ManifestNotFound", "JumbfNotFound")
    )


def _prepare_parent(settings_json: str, parent: _Parent) -> _Parent:
    """Check ``parent`` and, for a preserved manifest store, build its
    ingredient definition. Raises :class:`InvalidParentIngredientError`.

    An original asset must be readable as its content type but needn't carry
    a manifest (its hash is still recorded); c2pa reads and validates any
    store it holds when it is added. A manifest store must be readable and
    have an active manifest. c2pa can't build an ingredient from a bare store,
    so the store becomes the ingredient's ``manifest_data`` resource, with the
    active manifest and the validation results c2pa computed for it under this
    client's trust settings. Hard-binding mismatches are left out of those
    results: they hash the original asset, which a preserved manifest comes
    without.
    """
    try:
        reader = c2pa.Reader(
            parent.format, io.BytesIO(parent.data), None, context=_context(settings_json)
        )
    except Exception as e:  # noqa: BLE001
        if parent.is_manifest:
            raise InvalidParentIngredientError(
                f"the parent manifest is not a readable C2PA manifest store: {e}"
            ) from e
        if not _is_manifest_not_found(e):
            raise InvalidParentIngredientError(
                f"the parent asset can't be read as {parent.format}: {e}"
            ) from e
        logger.info("Parent asset carries no C2PA manifest; recording its hash only")
        _check_parent_asset(settings_json, parent)
        return parent
    if not parent.is_manifest:
        reader.close()
        _check_parent_asset(settings_json, parent)
        return parent
    try:
        store = json.loads(reader.json())
    except Exception as e:  # noqa: BLE001
        raise InvalidParentIngredientError(f"cannot read the parent manifest: {e}") from e
    finally:
        reader.close()

    active = store.get("active_manifest")
    if not active or active not in store.get("manifests", {}):
        raise InvalidParentIngredientError("the parent manifest store has no active manifest")

    results = copy.deepcopy(store.get("validation_results") or {})
    current = results.get("activeManifest")
    if isinstance(current, dict) and isinstance(current.get("failure"), list):
        current["failure"] = [
            f for f in current["failure"] if f.get("code") not in _HARD_BINDING_MISMATCHES
        ]

    title = parent.title
    if not parent.title_given:
        title = store["manifests"][active].get("title") or title
    ingredient = parent_ingredient_json(title, SIDECAR_MIME_TYPE)
    ingredient["active_manifest"] = active
    ingredient["validation_results"] = results
    ingredient["manifest_data"] = {
        "format": SIDECAR_MIME_TYPE,
        "identifier": _PARENT_MANIFEST_RESOURCE,
    }
    return replace(parent, title=title, ingredient=ingredient)


def _check_parent_asset(settings_json: str, parent: _Parent) -> None:
    """Fail now, before any network call, if c2pa can't take the original
    asset as an ingredient (e.g. it isn't a valid file of its content type)."""
    builder = c2pa.Builder(copy.deepcopy(MANIFEST_JSON), _context(settings_json))
    try:
        _add_parent(builder, parent)
    finally:
        builder.close()


def _check_no_own_manifest(settings_json: str, content_type: str, asset: bytes) -> None:
    """A supplied parent must be the asset's only provenance: refuse an asset
    that still carries a manifest of its own rather than silently replace it."""
    if content_type == "image/jxl":
        asset = wrap_jxl_codestream(asset)
    if _has_manifest(settings_json, c2pa_format(content_type), asset):
        raise InvalidParentIngredientError(
            "the asset being signed already carries its own C2PA manifest; sign it "
            "without a parent to extend that manifest, or remove the manifest to "
            "record the supplied parent instead"
        )


def _parent_definition(definition: dict, parent: _Parent) -> dict:
    """``definition`` with a preserved manifest store's ingredient declared;
    an original asset is added to the builder by :func:`_add_parent`."""
    if parent.ingredient is not None:
        definition = dict(definition)
        definition["ingredients"] = list(definition.get("ingredients", [])) + [
            parent.ingredient
        ]
    return definition


def _add_parent(builder: "c2pa.Builder", parent: _Parent) -> None:
    """Record ``parent`` as the ``parentOf`` ingredient that the actions
    reference, carrying its manifest store into the new one and, for an
    original asset, its SHA-256 hash."""
    if parent.ingredient is not None:
        builder.add_resource(_PARENT_MANIFEST_RESOURCE, io.BytesIO(parent.data))
        return
    try:
        builder.add_ingredient_from_stream(
            parent_ingredient_json(parent.title, parent.format, parent.asset_sha256),
            parent.format,
            io.BytesIO(parent.data),
        )
    except c2pa.C2paError as e:
        raise InvalidParentIngredientError(
            f"the parent asset can't be read as {parent.format}: {e}"
        ) from e


def _signing_cause(*signers: Optional[SslProvenanceSigner]) -> Optional[BaseException]:
    """The exception raised inside a signing callback, if any; c2pa reports only
    that the callback failed."""
    for s in signers:
        if s is not None and s.last_error is not None:
            return s.last_error
    return None


def _context(settings_json: str) -> c2pa.Context:
    return c2pa.Context(c2pa.Settings.from_json(settings_json))


def _timestamp_manifest(manifest: bytes, signer: SslProvenanceSigner) -> bytes:
    """``manifest`` with the claim signature's ``sigTst2`` timestamp (the
    token ``signHash`` returned for it) written into c2pa's padding."""
    claim = signer.last_signature
    if claim is None:
        raise C2paSigningError("the claim signature has no timestamp token")
    try:
        return cose.add_sigtst2(
            manifest, claim.protected, claim.signature, claim.time_stamp_token
        )
    except ValueError as e:
        raise C2paSigningError(f"cannot add the claim timestamp: {e}") from e


def _timestamp_asset(fmt: str, signed: bytes, manifest: bytes, signer: SslProvenanceSigner) -> bytes:
    """``signed`` (an asset with ``manifest`` embedded) with the claim
    timestamp added to the embedded manifest.

    The patched manifest has the same length, so it replaces the embedded
    copy in place: first in the format's embedded form (which carries any
    per-format framing and checksums, e.g. JPEG APP11 segments or the PNG
    chunk CRC), else as raw bytes for formats that store the manifest
    contiguously without a checksum (BMFF, RIFF, TIFF...), else base64-encoded
    (SVG).
    """
    patched = _timestamp_manifest(manifest, signer)

    candidates = []
    old_embedded = _native.format_embeddable(fmt, manifest)
    new_embedded = _native.format_embeddable(fmt, patched)
    if old_embedded and new_embedded and len(old_embedded) == len(new_embedded):
        candidates.append((old_embedded, new_embedded))
    candidates.append((manifest, patched))
    # SVG carries the manifest base64-encoded inside its XML.
    candidates.append((base64.b64encode(manifest), base64.b64encode(patched)))

    for old, new in candidates:
        if signed.count(old) == 1:
            return signed.replace(old, new)
    raise C2paSigningError(
        f"cannot locate the manifest in the signed {fmt} asset to add the claim timestamp"
    )


def _sign_pdf_sidecar(
    settings_json: str,
    signer: SslProvenanceSigner,
    asset: bytes,
    custom_assertions: Sequence[dict],
    ai_disclosure: Optional[AiDisclosure] = None,
    parent: Optional[_Parent] = None,
) -> bytes:
    """PDF has no write handler in c2pa; produce a sidecar manifest through the
    data-hashed embeddable workflow instead. The sidecar always starts a new
    manifest store, so an AI disclosure is allowed here unless a parent is
    supplied. A supplied ``parent`` replaces the PDF itself as the parentOf
    ingredient."""
    fmt = PDF_MIME_TYPE
    if ai_disclosure:
        base = ai_generated_manifest(ai_disclosure)
    elif parent is not None:
        base = derived_manifest(parent.actions)
    else:
        base = MANIFEST_JSON
    definition = manifest_definition(base, custom_assertions)
    if parent is not None:
        definition = _parent_definition(definition, parent)
    builder = c2pa.Builder(definition, _context(settings_json))
    c2pa_signer = signer.to_c2pa_signer()
    try:
        if parent is not None:
            _add_parent(builder, parent)
        elif ai_disclosure is None:
            # Capture the incoming (manifest-less) PDF as a parentOf ingredient
            # so the c2pa.opened action can reference the original by its hash.
            builder.add_ingredient_from_stream(
                parent_ingredient_json(fmt, fmt), fmt, io.BytesIO(asset)
            )

        # Create a placeholder to size the manifest.
        placeholder = _native.data_hashed_placeholder(
            builder, c2pa_signer.reserve_size(), fmt
        )

        # Hash the original PDF with an exclusion for the (not-embedded)
        # placeholder; c2pa computes the hash from the asset stream.
        data_hash = {
            "exclusions": [{"start": 0, "length": len(placeholder)}],
            "name": "source_hash",
            "alg": "sha256",
            "hash": [],
            "pad": [],
        }
        manifest = _native.sign_data_hashed_embeddable(
            builder, c2pa_signer, json.dumps(data_hash), fmt, asset
        )
        return _timestamp_manifest(manifest, signer)
    finally:
        c2pa_signer.close()
        builder.close()


def _sign_embedded(
    settings_json: str,
    signer: SslProvenanceSigner,
    cawg_signer: Optional[SslProvenanceSigner],
    cawg_roles: Sequence[str],
    content_type: str,
    asset: bytes,
    custom_assertions: Sequence[dict],
    ai_disclosure: Optional[AiDisclosure] = None,
    parent: Optional[_Parent] = None,
) -> bytes:
    # JPEG XL: a bare codestream must be wrapped into a container before a
    # manifest can be embedded; container input passes through.
    if content_type == "image/jxl":
        asset = wrap_jxl_codestream(asset)
    fmt = c2pa_format(content_type)

    # If the asset already carries a manifest, add a new manifest to the
    # existing store (chaining the prior manifest in as a parent ingredient)
    # rather than replacing it with a brand new store.
    has_manifest = _has_manifest(settings_json, fmt, asset)
    if ai_disclosure is not None and has_manifest:
        # c2pa.created must be the first action of a manifest with no parentOf
        # ingredient, which can't hold when there is earlier provenance.
        raise AiDisclosureUnsupportedError(
            "the asset already carries Content Credentials; an AI-generated "
            "c2pa.created action can only be declared on an asset without them"
        )

    if parent is not None:
        # A derived asset (transcoded, resized, trimmed...): the supplied
        # original, or its preserved manifest, is the parentOf ingredient,
        # so its provenance chain survives the processing that stripped it.
        # ProvenanceClient.sign has refused an asset with its own manifest.
        logger.info(
            "Adding a manifest with a c2pa.opened action on the supplied parent%s",
            "".join(f", {a['action']}" for a in parent.actions),
        )
        definition = manifest_definition(derived_manifest(parent.actions), custom_assertions)
        builder = c2pa.Builder(_parent_definition(definition, parent), _context(settings_json))
        _add_parent(builder, parent)
    elif ai_disclosure is not None:
        logger.info(
            "Asset has no manifest; adding a manifest with an AI-generated c2pa.created action"
        )
        # No ingredient: the asset is the AI output itself, not derived from one.
        builder = c2pa.Builder(
            manifest_definition(ai_generated_manifest(ai_disclosure), custom_assertions),
            _context(settings_json),
        )
    elif has_manifest:
        logger.info("Asset already has a manifest; adding a new manifest to the store")
        builder = c2pa.Builder(
            manifest_definition(MANIFEST_JSON_EDIT, custom_assertions),
            _context(settings_json),
        )
        # Edit intent captures the source as a parent ingredient (preserving
        # its manifest store) and adds a c2pa.opened action.
        builder.set_intent(c2pa.C2paBuilderIntent.EDIT)
    else:
        logger.info("Asset has no manifest; adding a manifest with a c2pa.opened action")
        builder = c2pa.Builder(
            manifest_definition(MANIFEST_JSON, custom_assertions),
            _context(settings_json),
        )
        builder.add_ingredient_from_stream(
            parent_ingredient_json(content_type, fmt), fmt, io.BytesIO(asset)
        )

    c2pa_signer = signer.to_c2pa_signer()
    try:
        if cawg_signer is not None:
            # The CAWG identity assertion is a dynamic assertion
            # (`cawg.identity`): the identity credential COSE-signs the signer
            # payload (referencing the hard-binding assertion) with its own
            # sigTst2 timestamp, while the claim is signed as usual.
            _native.add_credential_holder_identity(
                c2pa_signer,
                CAWG_X509_SIG_TYPE,
                cawg_signer.reserve_bytes(),
                cawg_signer.identity_signature,
                roles=cawg_roles,
            )

        out = io.BytesIO()
        manifest = builder.sign(c2pa_signer, fmt, io.BytesIO(asset), out)
        return _timestamp_asset(fmt, out.getvalue(), manifest, signer)
    finally:
        c2pa_signer.close()
        builder.close()


def _has_manifest(settings_json: str, fmt: str, asset: bytes) -> bool:
    try:
        reader = c2pa.Reader(fmt, io.BytesIO(asset), None, context=_context(settings_json))
    except Exception:  # noqa: BLE001 - unreadable/absent manifest means "no manifest"
        return False
    try:
        return reader.get_active_manifest() is not None
    except Exception:  # noqa: BLE001
        return False
    finally:
        reader.close()


@dataclass(frozen=True)
class _ValidatedRequest:
    credential_id: str
    content_type: str
    cawg_credential_id: Optional[str]
    cawg_roles: List[str]
    custom_assertions: List[dict]
    asset: bytes
    ai_disclosure: Optional[AiDisclosure] = None
    parent: Optional[_Parent] = None


def _read_input(value: Any, what: str) -> bytes:
    """Bytes from a bytes-like value or a binary stream (read to its end)."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    read = getattr(value, "read", None)
    if callable(read):
        data = read()
        if isinstance(data, (bytes, bytearray, memoryview)):
            return bytes(data)
        raise TypeError(f"{what} stream must be opened in binary mode")
    raise TypeError(f"{what} must be bytes or a binary stream, not {type(value).__name__}")


class SignRequest:
    """Inputs for one signing operation. Setters return the request, so calls
    chain::

        signed: bytes = (
            client.new_request()
            .set_access_token(token)
            .set_c2pa_certificate_id(credential_id)
            .set_content_type("image/jpeg")
            .set_asset(photo_bytes)
            .sign()
        )
    """

    def __init__(self, client: Optional[ProvenanceClient] = None) -> None:
        self._client = client
        self._access_token: Optional[str] = None
        self._c2pa_certificate_id: Optional[str] = None
        self._content_type: Optional[str] = None
        self._cawg_certificate_id: Optional[str] = None
        self._cawg_roles: List[str] = []
        self._custom_assertions: List[dict] = []
        self._ai_disclosure: Optional[AiDisclosure] = None
        self._asset: Optional[bytes] = None
        self._parent_data: Optional[bytes] = None
        self._parent_content_type: Optional[str] = None
        self._parent_title: Optional[str] = None
        self._processing_actions: List[ProcessingAction] = []

    # -- setters -----------------------------------------------------------------------

    def set_access_token(self, token: Union[str, "AccessToken"]) -> "SignRequest":
        """SSL.com eSigner (OAuth2) access token, sent to the Provenance API.

        Accepts the bare token, ``"Bearer <token>"``, or an
        :class:`~ssl_provenance_sdk.oauth.AccessToken` from
        :func:`~ssl_provenance_sdk.oauth.get_access_token`.
        """
        if isinstance(token, AccessToken):
            token = token.access_token
        token = token.strip()
        if token and not token.lower().startswith("bearer "):
            token = f"Bearer {token}"
        self._access_token = token
        return self

    def set_c2pa_certificate_id(self, credential_id: str) -> "SignRequest":
        """eSigner credential ID that signs the C2PA claim
        (required)."""
        self._c2pa_certificate_id = credential_id
        return self

    def set_content_type(self, content_type: str) -> "SignRequest":
        """MIME type of the asset (required). Parameters such as
        ``; charset=utf-8`` are ignored."""
        self._content_type = content_type
        return self

    def set_cawg_certificate_id(self, credential_id: Optional[str]) -> "SignRequest":
        """eSigner credential ID that signs a CAWG identity assertion
        (optional). When set, a ``cawg.identity``
        assertion is embedded. May equal the C2PA certificate ID."""
        self._cawg_certificate_id = credential_id
        return self

    def add_cawg_role(self, role: str) -> "SignRequest":
        """Add named-actor role(s) to the identity assertion, e.g. ``cawg.creator``. Comma-separated values add several roles.
        Requires :meth:`set_cawg_certificate_id`."""
        self._cawg_roles.extend(parse_cawg_roles([role]))
        return self

    def set_cawg_roles(self, roles: Iterable[str]) -> "SignRequest":
        """Replace the named-actor roles (see :meth:`add_cawg_role`)."""
        self._cawg_roles = parse_cawg_roles(roles)
        return self

    def add_custom_assertion(
        self,
        label: str,
        data: Any,
        kind: Optional[str] = None,
        created: Optional[bool] = None,
    ) -> "SignRequest":
        """Embed a custom assertion.

        Args:
            label: Assertion label; reverse-domain format for custom assertions
                (e.g. ``com.example.review``).
            data: The assertion payload, any JSON-serializable value.
            kind: ``"Cbor"`` (default) or ``"Json"``: how it is serialized.
            created: ``True`` puts it in ``created_assertions``; the default
                puts it in ``gathered_assertions``.
        """
        definition: dict = {"label": label, "data": data}
        if kind is not None:
            definition["kind"] = kind
        if created is not None:
            definition["created"] = created
        return self.add_custom_assertion_definition(definition)

    def add_custom_assertion_definition(
        self, definition: Union[Mapping[str, Any], Sequence[Mapping[str, Any]]]
    ) -> "SignRequest":
        """Embed custom assertion(s) given as a definition object
        (``{"label", "data", "kind"?, "created"?}``) or a list of them."""
        if isinstance(definition, Mapping):
            definition = dict(definition)
        elif isinstance(definition, Sequence) and not isinstance(definition, (str, bytes)):
            definition = [dict(d) if isinstance(d, Mapping) else d for d in definition]
        self._custom_assertions.extend(normalize_custom_assertions(definition))
        return self

    def add_encoded_custom_assertion(self, value: str) -> "SignRequest":
        """Embed custom assertion(s) given as base64url-encoded JSON definitions,
        optionally comma-separated."""
        self._custom_assertions.extend(parse_encoded_custom_assertions([value]))
        return self

    def set_ai_disclosure(
        self,
        software_agent: Union[str, Mapping[str, Any], AiDisclosure, None],
        description: Optional[str] = None,
        when: Union[str, "datetime.datetime", None] = None,
    ) -> "SignRequest":
        """Declare the asset as AI-generated (``ai_disclosure``).

        The manifest then records a single ``c2pa.created`` action with
        ``digitalSourceType`` ``trainedAlgorithmicMedia`` naming the AI tool,
        instead of the default ``c2pa.opened`` action and parent ingredient.

        ``software_agent`` is the AI tool: a name, or a mapping with ``name``
        (required), optional ``version`` and up to 16 namespaced extension keys
        such as ``com.ssl.modelIdentifier``. ``description`` defaults to
        ``"Generated by <name>"``; ``when`` (RFC 3339 string or timezone-aware
        ``datetime``) defaults to the time of signing. An
        :class:`~ssl_provenance_sdk.ai_disclosure.AiDisclosure` is also
        accepted, and ``None`` removes the disclosure.

        Only for assets without Content Credentials: signing an asset that
        already has a manifest raises :class:`AiDisclosureUnsupportedError`.
        The values are signer-asserted; you are responsible for their accuracy.
        Raises :class:`InvalidAiDisclosureError` if they are malformed.
        """
        if software_agent is None or isinstance(software_agent, AiDisclosure):
            self._ai_disclosure = software_agent
        else:
            self._ai_disclosure = AiDisclosure.create(software_agent, description, when)
        return self

    def set_parent_asset(
        self,
        data: Union[bytes, bytearray, memoryview, BinaryIO, None],
        content_type: Optional[str] = None,
        title: Optional[str] = None,
    ) -> "SignRequest":
        """The original asset that the asset being signed was produced from
        (by transcoding, re-encoding, resizing, trimming, cropping...).

        Processing usually strips Content Credentials. Supplying the original
        records it as the ``parentOf`` ingredient of the new manifest, opened
        by a ``c2pa.opened`` action, so its manifest store (for example an AI
        model provider's manifest) stays in the provenance chain. The SHA-256
        hash of the original file is recorded in the ingredient
        (:data:`~ssl_provenance_sdk.manifest.ASSET_HASH_KEY`). The original
        needn't carry a manifest; if it has none, only its hash is recorded.

        ``data`` is bytes or a binary stream, read to its end now.
        ``content_type`` is the original's MIME type (required; it may differ
        from the signed asset's, e.g. a MOV transcoded to MP4; an
        ``application/c2pa`` type is treated as :meth:`set_parent_manifest`).
        ``title`` names the ingredient (default: ``content_type``). Replaces
        any parent set with :meth:`set_parent_manifest`; ``None`` removes the
        parent. Describe the processing with :meth:`add_processing_action`.

        The original is only read locally: it is never sent to SSL.com.
        """
        if data is None:
            return self._clear_parent()
        self._parent_data = _read_input(data, "parent asset")
        self._parent_content_type = content_type or ""
        self._parent_title = title
        return self

    def set_parent_manifest(
        self,
        manifest: Union[bytes, bytearray, memoryview, BinaryIO, None],
        title: Optional[str] = None,
    ) -> "SignRequest":
        """The original asset's C2PA manifest store, preserved separately
        (an ``application/c2pa`` file, e.g. saved before processing stripped
        it), when the original asset itself isn't available.

        It becomes the ``parentOf`` ingredient as with
        :meth:`set_parent_asset`, keeping its provenance chain; no hash of the
        original asset is recorded. ``manifest`` is bytes or a binary stream,
        read to its end now. ``title`` names the ingredient (default: the
        store's active manifest title). Replaces any parent set with
        :meth:`set_parent_asset`; ``None`` removes the parent. Signing raises
        :class:`InvalidParentIngredientError` if it isn't a readable manifest
        store with an active manifest. It is only read locally.
        """
        if manifest is None:
            return self._clear_parent()
        self._parent_data = _read_input(manifest, "parent manifest")
        self._parent_content_type = SIDECAR_MIME_TYPE
        self._parent_title = title
        return self

    def _clear_parent(self) -> "SignRequest":
        self._parent_data = None
        self._parent_content_type = None
        self._parent_title = None
        return self

    def add_processing_action(
        self,
        action: Union[str, ProcessingAction],
        description: Optional[str] = None,
        digital_source_type: Optional[str] = None,
        software_agent: Union[str, Mapping[str, Any], None] = None,
        when: Union[str, "datetime.datetime", None] = None,
    ) -> "SignRequest":
        """Record how the asset was derived from its parent: ``c2pa.transcoded``,
        ``c2pa.edited`` (e.g. trimming), ``c2pa.resized``, ``c2pa.cropped`` or
        another of :data:`~ssl_provenance_sdk.processing.PROCESSING_ACTIONS`.

        Each action references the parent ingredient and follows the
        ``c2pa.opened`` action, in call order. Optional:

        * ``description``: free text.
        * ``digital_source_type``: an IPTC digital source type, by name or URI,
          e.g. ``compositeWithTrainedAlgorithmicMedia`` for content modified
          with generative AI.
        * ``software_agent``: the processing tool, a name or a mapping with
          ``name``, optional ``version`` and namespaced extension keys.
        * ``when``: an RFC 3339 string or timezone-aware ``datetime``.

        These are validated now, with the rules used for an AI disclosure,
        raising :class:`InvalidProcessingActionError`. A
        :class:`~ssl_provenance_sdk.processing.ProcessingAction` is also
        accepted. Requires a parent (:meth:`set_parent_asset` or
        :meth:`set_parent_manifest`) by the time the request is signed.
        """
        if not isinstance(action, ProcessingAction):
            action = ProcessingAction.create(
                action, description, digital_source_type, software_agent, when
            )
        self._processing_actions.append(action)
        return self

    def set_processing_actions(
        self, actions: Iterable[Union[str, ProcessingAction]]
    ) -> "SignRequest":
        """Replace the processing actions with action names or
        :class:`~ssl_provenance_sdk.processing.ProcessingAction` objects
        (see :meth:`add_processing_action`)."""
        self._processing_actions = [
            a if isinstance(a, ProcessingAction) else ProcessingAction.create(a)
            for a in actions
        ]
        return self

    def set_asset(self, data: Union[bytes, bytearray, memoryview]) -> "SignRequest":
        """The raw asset bytes to sign."""
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError(f"asset must be bytes, not {type(data).__name__}")
        self._asset = bytes(data)
        return self

    # -- getters -------------------------------------------------------------------

    @property
    def access_token(self) -> Optional[str]:
        return self._access_token

    @property
    def c2pa_certificate_id(self) -> Optional[str]:
        return self._c2pa_certificate_id

    @property
    def content_type(self) -> Optional[str]:
        return self._content_type

    @property
    def cawg_certificate_id(self) -> Optional[str]:
        return self._cawg_certificate_id

    @property
    def cawg_roles(self) -> List[str]:
        return list(self._cawg_roles)

    @property
    def custom_assertions(self) -> List[dict]:
        return list(self._custom_assertions)

    @property
    def ai_disclosure(self) -> Optional[AiDisclosure]:
        return self._ai_disclosure

    @property
    def asset(self) -> Optional[bytes]:
        return self._asset

    @property
    def parent(self) -> Optional[bytes]:
        """The parent asset or parent manifest bytes, if set."""
        return self._parent_data

    @property
    def parent_content_type(self) -> Optional[str]:
        """The parent's MIME type; ``application/c2pa`` for a parent manifest."""
        return self._parent_content_type

    @property
    def processing_actions(self) -> List[ProcessingAction]:
        return list(self._processing_actions)

    # -- execution --------------------------------------------------------------------

    def validate(self) -> _ValidatedRequest:
        """Check the inputs, raising a :class:`ProvenanceError` subclass naming
        the first problem found."""
        asset = self._asset if self._asset is not None else b""

        credential_id = self._c2pa_certificate_id or ""
        if not credential_id:
            raise MissingCredentialIdError()

        content_type = normalize_content_type(self._content_type)
        if not is_supported(content_type):
            raise UnsupportedMediaTypeError(content_type)

        cawg_credential_id = (self._cawg_certificate_id or "").strip() or None

        # The PDF sidecar workflow uses c2pa's data-hashed embeddable path,
        # which never processes dynamic assertions such as CAWG identity.
        if cawg_credential_id is not None and content_type == PDF_MIME_TYPE:
            raise CawgUnsupportedError(
                "the application/pdf sidecar workflow does not support dynamic assertions"
            )

        if self._cawg_roles and cawg_credential_id is None:
            raise InvalidCawgRoleError(", ".join(self._cawg_roles))

        parent = self._validated_parent()
        if parent is not None and self._ai_disclosure is not None:
            # c2pa.created must open a manifest with no parentOf ingredient.
            raise AiDisclosureUnsupportedError(
                "set_ai_disclosure() can't be combined with a parent ingredient: its "
                "c2pa.created action can't be used with a parentOf ingredient. To "
                "declare AI processing of the parent, pass digital_source_type="
                "'compositeWithTrainedAlgorithmicMedia' to add_processing_action()"
            )

        return _ValidatedRequest(
            credential_id=credential_id,
            content_type=content_type,
            cawg_credential_id=cawg_credential_id,
            cawg_roles=list(self._cawg_roles),
            custom_assertions=list(self._custom_assertions),
            asset=asset,
            ai_disclosure=self._ai_disclosure.resolved() if self._ai_disclosure else None,
            parent=parent,
        )

    def _validated_parent(self) -> Optional[_Parent]:
        if self._parent_data is None:
            if self._processing_actions:
                raise InvalidParentIngredientError(
                    "processing actions require a parent asset or parent manifest"
                )
            return None
        if not self._parent_data:
            raise InvalidParentIngredientError("the parent is empty")

        content_type = normalize_content_type(self._parent_content_type)
        if content_type in (SIDECAR_MIME_TYPE, "application/x-c2pa-manifest-store"):
            fmt = SIDECAR_MIME_TYPE
        elif not content_type:
            raise InvalidParentIngredientError("the parent asset's content type is required")
        elif not is_supported(content_type):
            raise InvalidParentIngredientError(
                f"unsupported parent asset media type: {content_type}"
            )
        else:
            fmt = c2pa_format(content_type)
        actions = [a.to_action(OPENED_INGREDIENT_ID) for a in self._processing_actions]
        title = (self._parent_title or "").strip()
        data = self._parent_data
        digest = None
        if fmt != SIDECAR_MIME_TYPE:
            digest = hashlib.sha256(data).digest()
            if content_type == "image/jxl":
                data = wrap_jxl_codestream(data)
        return _Parent(data, fmt, title or content_type, actions, bool(title), asset_sha256=digest)

    def sign(self) -> bytes:
        """Sign with the bound client (a default :class:`ProvenanceClient` if
        the request was created without one) and return the signed bytes.

        See :meth:`ProvenanceClient.sign` for what the bytes contain."""
        if self._client is None:
            self._client = ProvenanceClient()
        return self._client.sign(self)

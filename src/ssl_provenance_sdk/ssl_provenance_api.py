"""Client for the SSL.com Provenance API's credential and hash-signing routes.

The Provenance API relays these routes to SSL.com's CSC (Cloud Signature
Consortium) API v0, so request and response bodies follow the CSC API:

=====================================  =========================================
Provenance API route (``POST``)        Used for
=====================================  =========================================
``/v1/c2pa/credentials/list``          :meth:`SslProvenanceApi.list_credentials`
``/v1/c2pa/credentials/info``          :meth:`SslProvenanceApi.get_credential_info`
``/v1/c2pa/credentials/authorize``     :meth:`SslProvenanceApi.get_credentials_authorize`
``/v1/c2pa/signatures/signHash``       :meth:`SslProvenanceApi.sign_hash`
=====================================  =========================================

``signatures/signHash`` also returns one RFC 3161 ``TimeStampToken`` per
signature. Given COSE protected headers (``coseProtectedHeaders``), each token
covers the C2PA COSE countersignature structure for its signature, so it can be
embedded as that COSE_Sign1's ``sigTst2`` timestamp as-is.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from typing import Any, List, Optional, Sequence, Tuple

import requests

from .errors import SslProvenanceApiError

#: Path prefix of the Provenance API's credential and signing routes.
ROUTE_PREFIX = "/v1/c2pa"


@dataclass
class CredentialInfo:
    """Certificate chain and signing algorithm of an eSigner credential."""

    #: Certificate chain, each entry a DER-encoded X.509 certificate
    #: (end-entity first).
    certs: List[bytes]
    #: Signing algorithm OID reported by the CSC API (``key.algo[0]``).
    signature_algorithm: str


@dataclass
class SignedHashes:
    """``signatures/signHash`` result: base64 signatures and, aligned with
    them, base64 DER ``TimeStampToken`` values."""

    signatures: List[str]
    timestamps: List[str] = field(default_factory=list)


class SslProvenanceApi:
    """Thin wrapper over the Provenance API's credential and signing routes.

    ``access_token`` is sent verbatim as the ``Authorization`` header, so it
    must include the scheme (``"Bearer <token>"``). ``endpoint`` is the
    Provenance API base URL (e.g. ``https://mss.ssl.com``).
    """

    def __init__(
        self,
        access_token: str,
        endpoint: str,
        session: Optional[requests.Session] = None,
        timeout: Optional[float] = None,
    ) -> None:
        self._access_token = access_token
        self._endpoint = endpoint.rstrip("/")
        self._session = session or requests.Session()
        self._timeout = timeout

    def _url(self, path: str) -> str:
        return f"{self._endpoint}{ROUTE_PREFIX}{path}"

    def _post(self, path: str, body: dict) -> Tuple[int, Any]:
        try:
            resp = self._session.post(
                self._url(path),
                headers={
                    "content-type": "application/json",
                    "Authorization": self._access_token,
                },
                data=json.dumps(body),
                timeout=self._timeout,
            )
        except requests.RequestException as e:
            raise SslProvenanceApiError(str(e), prefix="HTTP error") from e

        if not resp.content:
            return resp.status_code, {}
        try:
            return resp.status_code, resp.json()
        except ValueError as e:
            raise SslProvenanceApiError(str(e), prefix="JSON error") from e

    @staticmethod
    def _api_error(payload: Any) -> SslProvenanceApiError:
        return SslProvenanceApiError(json.dumps(payload, separators=(",", ":")))

    def list_credentials(self, client_data: Optional[str] = None) -> List[str]:
        """IDs of the credentials the access token can use. ``client_data``
        is passed to the CSC API as ``clientData`` (e.g. ``"C2PA_L1"``)."""
        body: dict = {}
        if client_data is not None:
            body["clientData"] = client_data

        status, payload = self._post("/credentials/list", body)

        if status != 200:
            raise self._api_error(payload)

        ids = payload.get("credentialIDs") if isinstance(payload, dict) else None
        if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
            raise SslProvenanceApiError("missing credentialIDs", prefix="JSON error")
        return ids

    def get_credential_info(self, credential_id: str) -> CredentialInfo:
        """Fetch the certificate chain and signing algorithm of a credential."""
        status, payload = self._post(
            "/credentials/info",
            {"credentialID": credential_id, "certificates": "chain"},
        )

        if status != 200:
            raise self._api_error(payload)

        cert_arr = _pointer(payload, "cert", "certificates")
        if not isinstance(cert_arr, list):
            raise SslProvenanceApiError("missing cert.certificates")

        certs = []
        for entry in cert_arr:
            if not isinstance(entry, str):
                raise SslProvenanceApiError("cert entry not a string")
            certs.append(_b64decode(entry))

        algos = _pointer(payload, "key", "algo")
        signature_algorithm = algos[0] if isinstance(algos, list) and algos else None
        if not isinstance(signature_algorithm, str):
            raise SslProvenanceApiError("missing key.algo[0]")

        return CredentialInfo(certs=certs, signature_algorithm=signature_algorithm)

    def get_credentials_authorize(
        self,
        credential_id: str,
        num_signatures: int,
        hashes: Sequence[str],
    ) -> str:
        """Authorize signing ``num_signatures`` hashes; returns the SAD token."""
        body: dict = {
            "credentialID": credential_id,
            "numSignatures": num_signatures,
            "hash": list(hashes),
        }

        status, payload = self._post("/credentials/authorize", body)

        if status != 200:
            raise self._api_error(payload)

        sad = payload.get("SAD") if isinstance(payload, dict) else None
        if not isinstance(sad, str):
            raise SslProvenanceApiError("missing SAD", prefix="JSON error")
        return sad

    def sign_hash(
        self,
        credential_id: str,
        sad: str,
        hashes: Sequence[str],
        sig_algo: str,
        cose_protected_headers: Optional[Sequence[bytes]] = None,
    ) -> SignedHashes:
        """Sign one or more hashes.

        Returns the base64 signatures and one base64 ``TimeStampToken`` per
        signature. With ``cose_protected_headers`` (one serialized COSE
        protected header per hash), each token covers the C2PA COSE
        countersignature structure for its signature instead of the raw
        signature.
        """
        body: dict = {
            "credentialID": credential_id,
            "SAD": sad,
            "hash": list(hashes),
            "signAlgo": sig_algo,
        }
        if cose_protected_headers is not None:
            body["coseProtectedHeaders"] = [
                base64.b64encode(h).decode("ascii") for h in cose_protected_headers
            ]

        status, payload = self._post("/signatures/signHash", body)

        if status != 200:
            raise self._api_error(payload)

        sigs = payload.get("signatures") if isinstance(payload, dict) else None
        if not isinstance(sigs, list):
            raise SslProvenanceApiError("missing signatures", prefix="JSON error")

        timestamps = payload.get("timestamps", [])
        if not isinstance(timestamps, list) or not all(
            isinstance(t, str) for t in timestamps
        ):
            raise SslProvenanceApiError("timestamps is not a list of strings", prefix="JSON error")
        return SignedHashes(signatures=sigs, timestamps=timestamps)


def _pointer(value: Any, *keys: str) -> Any:
    """Walk nested dicts like ``serde_json::Value::pointer``; ``None`` if absent."""
    for key in keys:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value


def _b64decode(value: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except ValueError as e:
        raise SslProvenanceApiError(str(e), prefix="Base64 decode error") from e

"""Signer backed by an SSL.com eSigner credential via the Provenance API."""

from __future__ import annotations

import base64
import hashlib
import logging
import ssl
from dataclasses import dataclass
from typing import List, Optional

import c2pa

from . import cose
from .ssl_provenance_api import SslProvenanceApi
from .errors import SslProvenanceApiError

logger = logging.getLogger(__name__)

#: Fixed allowance for everything in a COSE signature other than the
#: certificate chain and the RFC 3161 timestamp token: the raw signature itself,
#: the protected/unprotected header maps, and CBOR framing.
SIG_OVERHEAD_RESERVE = 1024

#: Allowance for the RFC 3161 timestamp token embedded as the ``sigTst2``
#: countersignature, which carries the TSA's own certificate chain. Deliberately
#: generous: under-reserving is a hard signing failure, not a graceful shrink.
TIMESTAMP_RESERVE = 10_000

#: ``sig_type`` of a CAWG identity assertion signed with an X.509 certificate.
CAWG_X509_SIG_TYPE = "cawg.x509.cose"

#: CSC signing-algorithm OIDs mapped to c2pa algorithm names.
_SIGNING_ALG_BY_OID = {
    "1.2.840.10045.4.3.2": "es256",
    "1.2.840.10045.4.3.3": "es384",
    "1.2.840.10045.4.3.4": "es512",
    "1.2.840.113549.1.1.11": "ps256",
    "1.2.840.113549.1.1.12": "ps384",
    "1.2.840.113549.1.1.13": "ps512",
}

_C2PA_SIGNING_ALG = {
    "es256": c2pa.C2paSigningAlg.ES256,
    "es384": c2pa.C2paSigningAlg.ES384,
    "es512": c2pa.C2paSigningAlg.ES512,
    "ps256": c2pa.C2paSigningAlg.PS256,
    "ps384": c2pa.C2paSigningAlg.PS384,
    "ps512": c2pa.C2paSigningAlg.PS512,
}


def map_signing_alg(oid: str) -> str:
    """Map a CSC algorithm OID to a c2pa algorithm name; unknown OIDs fall back
    to ``es256``."""
    return _SIGNING_ALG_BY_OID.get(oid, "es256")


@dataclass
class CoseSignature:
    """One COSE_Sign1 signature produced by :meth:`SslProvenanceSigner.sign`."""

    #: Serialized COSE protected header the signature was made under.
    protected: bytes
    #: The signature as it appears in the COSE_Sign1 (P1363 for ECDSA).
    signature: bytes
    #: DER ``TimeStampToken`` covering the COSE countersignature structure,
    #: ready to embed as ``sigTst2``.
    time_stamp_token: bytes


class SslProvenanceSigner:
    """Signs C2PA claims and CAWG identity payloads with an eSigner credential.

    Every signature is one Provenance API round-trip pair:
    ``credentials/authorize`` for a SAD over the SHA-256 digest, then
    ``signatures/signHash``. When the bytes to sign are a COSE_Sign1
    ``Sig_structure`` (always, for C2PA and CAWG), ``signHash`` is given the
    COSE protected header and returns the RFC 3161 timestamp token for the
    signature's ``sigTst2`` along with it; :attr:`signatures` keeps both.
    """

    def __init__(
        self,
        api: SslProvenanceApi,
        credential_id: str,
        certs_der: List[bytes],
        signature_algorithm: str,
    ) -> None:
        self.api = api
        self.credential_id = credential_id
        self.certs_der = list(certs_der)
        #: Algorithm OID sent to ``signatures/signHash`` as ``signAlgo``.
        self.sig_algo = signature_algorithm
        #: c2pa algorithm name (``es256``, ``ps256``, ...).
        self.signing_alg = map_signing_alg(signature_algorithm)
        #: COSE signatures made so far, oldest first, with their timestamps.
        self.signatures: List[CoseSignature] = []
        #: Last exception raised while signing. c2pa only sees a failed
        #: callback, so this keeps the real cause for error reporting.
        self.last_error: Optional[BaseException] = None

    @property
    def c2pa_signing_alg(self) -> c2pa.C2paSigningAlg:
        return _C2PA_SIGNING_ALG[self.signing_alg]

    def reserve_bytes(self) -> int:
        """Upper bound on the size of a COSE signature produced by this signer.

        Sizes the CAWG identity assertion, whose space must be claimed before
        the signature exists; c2pa fills the slack with zero padding. Derived
        from the actual certificate chain so the padding stays proportional to
        what the signature needs. Overshooting only wastes bytes; undershooting
        fails the sign call outright.
        """
        cert_chain_len = sum(len(c) for c in self.certs_der)
        return SIG_OVERHEAD_RESERVE + cert_chain_len + TIMESTAMP_RESERVE

    def certs_pem(self) -> str:
        """The certificate chain as concatenated PEM, end-entity first."""
        return "".join(ssl.DER_cert_to_PEM_cert(der) for der in self.certs_der)

    def sign(self, data: bytes) -> bytes:
        """Sign ``data`` through the Provenance API and return the raw
        signature. If ``data`` is a COSE_Sign1 ``Sig_structure``, the matching
        ``sigTst2`` timestamp token is recorded in :attr:`signatures`."""
        try:
            hash_b64 = base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")
            hashes = [hash_b64]
            protected = cose.signature1_protected_header(data)

            sad = self.api.get_credentials_authorize(self.credential_id, 1, hashes)
            signed = self.api.sign_hash(
                self.credential_id,
                sad,
                hashes,
                self.sig_algo,
                [protected] if protected is not None else None,
            )

            if not signed.signatures:
                raise SslProvenanceApiError("no signature returned")
            signature = _b64decode(signed.signatures[0])

            if protected is not None:
                self.signatures.append(self._cose_signature(protected, signature, signed.timestamps))
            return signature
        except BaseException as e:
            self.last_error = e
            raise

    def _cose_signature(
        self, protected: bytes, signature: bytes, timestamps: List[str]
    ) -> CoseSignature:
        """Pair a signature with its timestamp token, checking that the token
        covers the signature's COSE countersignature structure."""
        if not timestamps:
            raise SslProvenanceApiError("no timestamp returned with the signature", prefix="JSON error")
        token = _b64decode(timestamps[0])

        cose_sig = cose.to_p1363(signature, self.signing_alg, self.certs_der[0] if self.certs_der else None)
        try:
            covered = cose.time_stamp_token_covers(token, cose.countersign_data(protected, cose_sig))
        except ValueError as e:
            raise SslProvenanceApiError(str(e), prefix="Timestamp error") from e
        if not covered:
            raise SslProvenanceApiError(
                "the timestamp token does not cover the COSE countersignature "
                "(the Provenance API must support coseProtectedHeaders)",
                prefix="Timestamp error",
            )
        return CoseSignature(protected=protected, signature=cose_sig, time_stamp_token=token)

    def to_c2pa_signer(self) -> c2pa.Signer:
        """A c2pa claim signer that calls back into :meth:`sign`.

        c2pa gets no TSA: it reserves timestamp space in the claim signature
        as zero padding, which :func:`~ssl_provenance_sdk.cose.add_sigtst2`
        later fills with the token from :attr:`last_signature`.
        """
        return c2pa.Signer.from_callback(
            self.sign, self.c2pa_signing_alg, self.certs_pem(), None
        )

    @property
    def last_signature(self) -> Optional[CoseSignature]:
        """The most recent COSE signature (the claim signature, once c2pa has
        signed the claim)."""
        return self.signatures[-1] if self.signatures else None

    def time_stamp(self, message: bytes) -> bytes:
        """The recorded timestamp token covering ``message`` (a COSE
        countersignature structure built from one of :attr:`signatures`)."""
        digest = hashlib.sha256(message).digest()
        for s in reversed(self.signatures):
            if hashlib.sha256(cose.countersign_data(s.protected, s.signature)).digest() == digest:
                return s.time_stamp_token
        raise RuntimeError("no timestamp token recorded for this signature")

    def identity_signature(self, signer_payload: bytes) -> bytes:
        """The ``cawg.x509.cose`` signature for a CAWG ``signer_payload``:
        a detached COSE_Sign1 with this credential's chain and a ``sigTst2``
        timestamp."""
        try:
            return cose.sign1_detached(
                signer_payload,
                self.signing_alg,
                self.certs_der,
                self.sign,
                self.time_stamp,
            )
        except BaseException as e:
            self.last_error = e
            raise


def _b64decode(value: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except ValueError as e:
        raise SslProvenanceApiError(str(e), prefix="Base64 decode error") from e

"""COSE_Sign1 construction for the CAWG X.509 identity assertion.

c2pa's ``X509CredentialHolder`` signs the CAWG ``signer_payload`` as a detached
COSE_Sign1 with an RFC 3161 ``sigTst2`` countersignature timestamp. The native
library's X.509 identity entry point drops the identity signer's TSA, so the SDK
hands c2pa a credential-holder callback instead and assembles the same
structure here:

* protected header: ``alg`` and ``x5chain`` (RFC 9360)
* signature over ``Sig_structure("Signature1", protected, h'', payload)``
* unprotected header: ``sigTst2`` = ``{"tstTokens": [{"val": TimeStampToken}]}``
  timestamping ``Sig_structure("CounterSignature", protected, h'', bstr(sig))``
* payload detached (``nil``), CBOR tag 18

The timestamp tokens come from the Provenance API's ``signatures/signHash``
route, which timestamps exactly that countersignature structure. The C2PA claim
signature is built by c2pa, which can only fetch a timestamp from a TSA itself;
the SDK signs the claim without one and :func:`add_sigtst2` then writes the
token into the zero padding c2pa reserves in the claim's COSE_Sign1.
"""

from __future__ import annotations

import hashlib
import io
from typing import Callable, List, Mapping, Optional, Sequence, Tuple

import cbor2
from asn1crypto import algos, cms, tsp, x509

COSE_SIGN1_TAG = 18
_HEADER_ALG = 1
_HEADER_X5CHAIN = 33

#: COSE algorithm identifiers (RFC 9053 / RFC 8230) keyed by c2pa alg name.
COSE_ALGORITHMS = {
    "es256": -7,
    "es384": -35,
    "es512": -36,
    "ps256": -37,
    "ps384": -38,
    "ps512": -39,
    "ed25519": -8,
}

#: P1363 (raw ``r || s``) component length per named curve.
_CURVE_COMPONENT_LEN = {
    "secp256r1": 32,
    "secp384r1": 48,
    "secp521r1": 66,
}

_ALG_COMPONENT_LEN = {"es256": 32, "es384": 48, "es512": 66}


def protected_header(alg: str, cert_chain: Sequence[bytes]) -> bytes:
    """Serialized protected header: ``alg`` then ``x5chain``.

    A single certificate is a byte string; a chain is an array of them.
    """
    if alg not in COSE_ALGORITHMS:
        raise ValueError(f"unsupported COSE signing algorithm: {alg}")
    chain = list(cert_chain)
    x5chain = chain[0] if len(chain) == 1 else chain
    return cbor2.dumps({_HEADER_ALG: COSE_ALGORITHMS[alg], _HEADER_X5CHAIN: x5chain})


def sig_structure(context: str, protected: bytes, payload: bytes) -> bytes:
    """``Sig_structure`` (RFC 9052 §4.4) with empty external AAD."""
    return cbor2.dumps([context, protected, b"", payload])


def signature1_protected_header(to_be_signed: bytes) -> Optional[bytes]:
    """The serialized protected header inside a COSE_Sign1 ``Sig_structure``
    (``["Signature1", protected, external_aad, payload]``), or ``None`` when
    ``to_be_signed`` is not one."""
    try:
        value = cbor2.loads(to_be_signed)
    except (cbor2.CBORDecodeError, ValueError, TypeError):
        return None
    if (
        isinstance(value, list)
        and len(value) == 4
        and value[0] == "Signature1"
        and all(isinstance(v, bytes) for v in value[1:])
    ):
        return value[1]
    return None


def countersign_data(protected: bytes, signature: bytes) -> bytes:
    """What a ``sigTst2`` timestamp covers: ``Sig_structure("CounterSignature",
    protected, h'', bstr(signature))``, ``signature`` in COSE (P1363) form."""
    return sig_structure("CounterSignature", protected, cbor2.dumps(signature))


def time_stamp_token_imprint(token: bytes) -> Tuple[str, bytes]:
    """``(hash algorithm, hashed message)`` of a DER ``TimeStampToken``.

    Raises :class:`ValueError` if ``token`` is not a CMS ``SignedData``
    carrying a ``TSTInfo``.
    """
    try:
        info = cms.ContentInfo.load(token)
        if info["content_type"].native != "signed_data":
            raise ValueError("not a CMS SignedData")
        encap = info["content"]["encap_content_info"]
        if encap["content_type"].native != "tst_info":
            raise ValueError("SignedData does not carry a TSTInfo")
        tst_info = encap["content"].parsed
        if not isinstance(tst_info, tsp.TSTInfo):
            tst_info = tsp.TSTInfo.load(encap["content"].native)
        imprint = tst_info["message_imprint"]
        return imprint["hash_algorithm"]["algorithm"].native, imprint["hashed_message"].native
    except (ValueError, TypeError, KeyError) as e:
        raise ValueError(f"invalid timestamp token: {e}") from e


def time_stamp_token_covers(token: bytes, message: bytes) -> bool:
    """True if ``token``'s message imprint is the digest of ``message``."""
    alg, digest = time_stamp_token_imprint(token)
    try:
        return hashlib.new(alg.replace("_", "-"), message).digest() == digest
    except ValueError:
        return False


def _sign1_spans(data: bytes, protected: bytes) -> List[Tuple[int, int, list]]:
    """``(start, end, [protected, unprotected, payload, signature])`` of every
    tagged COSE_Sign1 in ``data`` with this exact protected header."""
    # Tag 18 (0xd2), array of 4 (0x84), then the protected header bstr.
    marker = b"\xd2\x84" + cbor2.dumps(protected)

    spans = []
    start = data.find(marker)
    while start != -1:
        stream = io.BytesIO(data[start:])
        try:
            value = cbor2.CBORDecoder(stream).decode()
        except (cbor2.CBORDecodeError, ValueError, TypeError, EOFError):
            value = None
        if (
            isinstance(value, cbor2.CBORTag)
            and value.tag == COSE_SIGN1_TAG
            and isinstance(value.value, (list, tuple))  # cbor2 decodes tag content as a tuple
            and len(value.value) == 4
        ):
            spans.append((start, start + stream.tell(), list(value.value)))
        start = data.find(marker, start + 1)
    return spans


def _padded_unprotected(base: dict, size: int, encode: Callable[[dict], bytes]) -> bytes:
    """``encode(base + padding)`` at exactly ``size`` bytes, padding with
    zero-filled ``pad`` (and, if needed to hit the size, ``pad2``) entries the
    way c2pa does."""
    for extra in ({}, {"pad2": b""}):
        # An empty pad, then grow it; the bstr length prefix grows by up to
        # 8 bytes along the way, so try the few lengths around the estimate.
        need = size - len(encode({**base, **extra, "pad": b""}))
        for n in range(need, max(need - 9, -1), -1):
            candidate = encode({**base, **extra, "pad": bytes(n)})
            if len(candidate) == size:
                return candidate
    raise ValueError("the timestamp token does not fit in the space c2pa reserved")


def add_sigtst2(manifest: bytes, protected: bytes, signature: bytes, token: bytes) -> bytes:
    """Write ``token`` as the ``sigTst2`` timestamp of the COSE_Sign1 in
    ``manifest`` with this protected header and signature.

    The COSE_Sign1 must carry c2pa's zero ``pad`` (the space c2pa reserves for
    a timestamp) and no timestamp yet. The padding shrinks by as much as the
    timestamp grows, so the result has the same length as ``manifest`` and
    every offset and hash computed over the rest of it stays valid. The
    unprotected header is not covered by the signature.

    Raises :class:`ValueError` when there is no such COSE_Sign1 or the token
    does not fit.
    """
    matches = [
        (start, end, sign1)
        for start, end, sign1 in _sign1_spans(manifest, protected)
        if sign1[3] == signature
        and isinstance(sign1[1], Mapping)
        and "pad" in sign1[1]
        and "sigTst" not in sign1[1]
        and "sigTst2" not in sign1[1]
    ]
    if len(matches) != 1:
        raise ValueError(
            f"expected one untimestamped claim signature in the manifest, found {len(matches)}"
        )
    start, end, (prot, unprotected, payload, sig) = matches[0]

    base = {k: v for k, v in unprotected.items() if k not in ("pad", "pad2")}
    base = {"sigTst2": {"tstTokens": [{"val": token}]}, **base}

    def encode(header: dict) -> bytes:
        return cbor2.dumps(cbor2.CBORTag(COSE_SIGN1_TAG, [prot, header, payload, sig]))

    patched = _padded_unprotected(base, end - start, encode)
    return manifest[:start] + patched + manifest[end:]


def to_p1363(signature: bytes, alg: str, signing_cert: Optional[bytes]) -> bytes:
    """Convert a DER ``ECDSA-Sig-Value`` to the raw ``r || s`` form COSE needs.

    Signatures that are not DER (already raw), and non-EC algorithms, are
    returned unchanged. The component length comes from the signing
    certificate's curve, falling back to the algorithm.
    """
    if alg not in _ALG_COMPONENT_LEN:
        return signature
    try:
        parsed = algos.DSASignature.load(signature, strict=True)
        r = parsed["r"].native
        s = parsed["s"].native
    except (ValueError, TypeError):
        return signature

    size = _ALG_COMPONENT_LEN[alg]
    if signing_cert is not None:
        try:
            cert = x509.Certificate.load(signing_cert)
            curve = cert.public_key["algorithm"]["parameters"].chosen.native
            size = _CURVE_COMPONENT_LEN.get(curve, size)
        except (ValueError, TypeError, KeyError, AttributeError):
            pass

    return r.to_bytes(size, "big") + s.to_bytes(size, "big")


def sign1_detached(
    payload: bytes,
    alg: str,
    cert_chain: Sequence[bytes],
    sign: Callable[[bytes], bytes],
    time_stamp: Optional[Callable[[bytes], bytes]] = None,
) -> bytes:
    """Produce a tagged, detached-payload COSE_Sign1 over ``payload``.

    Args:
        payload: The bytes to sign (for CAWG, the CBOR ``signer_payload``).
        alg: c2pa algorithm name (``es256``, ``ps256``, ...).
        cert_chain: DER certificates, end-entity first.
        sign: Raw signer: returns the signature over the bytes it is given.
        time_stamp: Returns a DER ``TimeStampToken`` for the bytes it is given,
            or ``None`` to omit ``sigTst2``.
    """
    protected = protected_header(alg, cert_chain)

    signature = sign(sig_structure("Signature1", protected, payload))
    signature = to_p1363(signature, alg, cert_chain[0] if cert_chain else None)

    unprotected: dict = {}
    if time_stamp is not None:
        countersign_data = sig_structure(
            "CounterSignature", protected, cbor2.dumps(signature)
        )
        token = time_stamp(countersign_data)
        unprotected["sigTst2"] = {"tstTokens": [{"val": token}]}

    return cbor2.dumps(
        cbor2.CBORTag(COSE_SIGN1_TAG, [protected, unprotected, None, signature])
    )

"""Fixtures: a throwaway PKI and an in-process fake of the Provenance API's
credential and hash-signing routes, including a fake timestamp authority."""

import base64
import datetime
import hashlib
import json
import secrets
import struct
import zlib

import cbor2
import pytest
from asn1crypto import algos, cms, core, tsp
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

API_ENDPOINT = "https://provenance.test"
ROUTE_PREFIX = "/v1/c2pa"
TOKEN = "Bearer test-token"
DOCUMENT_SIGNING_EKU = x509.ObjectIdentifier("1.3.6.1.5.5.7.3.36")


def _name(cn: str) -> x509.Name:
    return x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SDK Test"),
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        ]
    )


def _make_pki(leaf_cn: str):
    now = datetime.datetime.now(datetime.timezone.utc)
    root_key = ec.generate_private_key(ec.SECP256R1())
    root = (
        x509.CertificateBuilder()
        .subject_name(_name("SDK Test Root"))
        .issuer_name(_name("SDK Test Root"))
        .public_key(root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(root_key.public_key()), critical=False
        )
        .sign(root_key, hashes.SHA256())
    )

    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf = (
        x509.CertificateBuilder()
        .subject_name(_name(leaf_cn))
        .issuer_name(root.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(True, False, False, False, False, False, False, False, False),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([DOCUMENT_SIGNING_EKU, ExtendedKeyUsageOID.EMAIL_PROTECTION]),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()),
            critical=False,
        )
        .sign(root_key, hashes.SHA256())
    )
    return root, leaf, leaf_key


def _make_tsa(root, root_key):
    """A TSA certificate (critical timeStamping EKU) issued by ``root``."""
    now = datetime.datetime.now(datetime.timezone.utc)
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name("SDK Test TSA"))
        .issuer_name(root.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(True, False, False, False, False, False, False, False, False),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()),
            critical=False,
        )
        .sign(root_key, hashes.SHA256())
    )
    return cert, key


class FakeTsa:
    """Issues RFC 3161 ``TimeStampToken`` values (DER CMS ``SignedData``)."""

    def __init__(self, cert, key):
        self.cert_der = cert.public_bytes(serialization.Encoding.DER)
        self.key = key

    def token(self, message: bytes) -> bytes:
        return self.token_for_digest(hashlib.sha256(message).digest())

    def token_for_digest(self, digest: bytes) -> bytes:
        """Token whose SHA-256 message imprint is ``digest``."""
        tst_info = tsp.TSTInfo(
            {
                "version": "v1",
                "policy": "1.2.3.4.1",
                "message_imprint": {
                    "hash_algorithm": {"algorithm": "sha256"},
                    "hashed_message": digest,
                },
                "serial_number": int.from_bytes(secrets.token_bytes(8), "big"),
                "gen_time": datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0),
                "nonce": int.from_bytes(secrets.token_bytes(8), "big"),
            }
        ).dump()

        cert = asn1_x509.Certificate.load(self.cert_der)
        signed_attrs = cms.CMSAttributes(
            [
                {"type": "content_type", "values": ["tst_info"]},
                {"type": "message_digest", "values": [hashlib.sha256(tst_info).digest()]},
                {
                    "type": "signing_certificate_v2",
                    "values": [{"certs": [{"cert_hash": hashlib.sha256(self.cert_der).digest()}]}],
                },
            ]
        )
        signature = self.key.sign(signed_attrs.dump(), ec.ECDSA(hashes.SHA256()))
        signed_data = cms.SignedData(
            {
                "version": "v3",
                "digest_algorithms": [{"algorithm": "sha256"}],
                "encap_content_info": {
                    "content_type": "tst_info",
                    "content": core.ParsableOctetString(tst_info),
                },
                "certificates": [cert],
                "signer_infos": [
                    {
                        "version": "v1",
                        "sid": cms.SignerIdentifier(
                            {
                                "issuer_and_serial_number": {
                                    "issuer": cert.issuer,
                                    "serial_number": cert.serial_number,
                                }
                            }
                        ),
                        "digest_algorithm": {"algorithm": "sha256"},
                        "signed_attrs": signed_attrs,
                        "signature_algorithm": {"algorithm": "sha256_ecdsa"},
                        "signature": signature,
                    }
                ],
            }
        )
        return cms.ContentInfo({"content_type": "signed_data", "content": signed_data}).dump()


def _cose_signature(signature_der: bytes, protected: bytes) -> bytes:
    """The ECDSA signature in COSE (P1363) form, sized by the header's alg,
    as the Provenance API converts it before timestamping."""
    alg = cbor2.loads(protected).get(1)
    size = {-7: 32, -35: 48, -36: 66}.get(alg)
    if size is None:
        return signature_der
    parsed = algos.DSASignature.load(signature_der)
    return parsed["r"].native.to_bytes(size, "big") + parsed["s"].native.to_bytes(size, "big")


class FakeResponse:
    def __init__(self, status: int, payload: dict):
        self.status_code = status
        self.content = json.dumps(payload).encode()
        self.ok = 200 <= status < 300

    def json(self):
        return json.loads(self.content)


class FakeProvenanceApiSession:
    """Stands in for ``requests.Session``: answers the Provenance API's
    ``/v1/c2pa/credentials/*`` and ``signatures/signHash`` routes by signing
    with local keys and timestamping with ``tsa``, as the Provenance API does.
    ``credentials`` maps credential IDs to ``(chain_der, private_key)``.
    ``timestamp_raw_signature`` makes ``signHash`` ignore
    ``coseProtectedHeaders`` and timestamp the raw signature (an older API)."""

    def __init__(self, credentials, tsa):
        self.credentials = credentials
        self.tsa = tsa
        self.calls = []
        self.timestamp_raw_signature = False

    def post(self, url, headers=None, data=None, timeout=None):
        assert url.startswith(API_ENDPOINT + ROUTE_PREFIX), url
        path = url[len(API_ENDPOINT + ROUTE_PREFIX):]
        body = json.loads(data)
        self.calls.append((path, body))
        if headers.get("Authorization") != TOKEN:
            return FakeResponse(401, {"error": "invalid_token"})

        if path == "/credentials/list":
            return FakeResponse(200, {"credentialIDs": list(self.credentials)})

        cred = self.credentials.get(body.get("credentialID"))
        if cred is None:
            return FakeResponse(400, {"error": "invalid_request", "error_description": "unknown credential"})
        chain, key = cred

        if path == "/credentials/info":
            return FakeResponse(
                200,
                {
                    "cert": {"certificates": [base64.b64encode(c).decode() for c in chain]},
                    "key": {"algo": ["1.2.840.10045.4.3.2"]},
                },
            )
        if path == "/credentials/authorize":
            return FakeResponse(200, {"SAD": "sad-token"})
        if path == "/signatures/signHash":
            sigs = [
                key.sign(base64.b64decode(h), ec.ECDSA(utils.Prehashed(hashes.SHA256())))
                for h in body["hash"]
            ]
            headers = body.get("coseProtectedHeaders")
            if headers is None or self.timestamp_raw_signature:
                messages = sigs
            else:
                assert len(headers) == len(sigs)
                messages = []
                for sig, h in zip(sigs, headers):
                    protected = base64.b64decode(h)
                    cose_sig = _cose_signature(sig, protected)
                    messages.append(
                        cbor2.dumps(["CounterSignature", protected, b"", cbor2.dumps(cose_sig)])
                    )
            return FakeResponse(
                200,
                {
                    "signatures": [base64.b64encode(s).decode() for s in sigs],
                    "timestamps": [
                        base64.b64encode(self.tsa.token(m)).decode() for m in messages
                    ],
                },
            )
        return FakeResponse(404, {"error": "not found"})

    def get(self, *args, **kwargs):
        raise AssertionError("unexpected GET; the SDK should not download anything")


@pytest.fixture(scope="session")
def pki():
    claim_root, claim_leaf, claim_key = _make_pki("SDK Test Claim Signer")
    id_root, id_leaf, id_key = _make_pki("SDK Test Identity")
    tsa_root_key = ec.generate_private_key(ec.SECP256R1())
    tsa_root = (
        x509.CertificateBuilder()
        .subject_name(_name("SDK Test TSA Root"))
        .issuer_name(_name("SDK Test TSA Root"))
        .public_key(tsa_root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1))
        .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(tsa_root_key.public_key()), critical=False
        )
        .sign(tsa_root_key, hashes.SHA256())
    )
    tsa_cert, tsa_key = _make_tsa(tsa_root, tsa_root_key)
    der = lambda c: c.public_bytes(serialization.Encoding.DER)  # noqa: E731
    pem = lambda c: c.public_bytes(serialization.Encoding.PEM).decode()  # noqa: E731
    return {
        "credentials": {
            "claim-cred": ([der(claim_leaf), der(claim_root)], claim_key),
            "identity-cred": ([der(id_leaf), der(id_root)], id_key),
        },
        "anchors": pem(claim_root) + pem(id_root),
        "tsa": FakeTsa(tsa_cert, tsa_key),
        "tsa_anchors": pem(tsa_root),
    }


@pytest.fixture()
def csc(pki):
    return FakeProvenanceApiSession(pki["credentials"], pki["tsa"])


def _png_chunk(kind: bytes, data: bytes) -> bytes:
    return (
        struct.pack(">I", len(data))
        + kind
        + data
        + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
    )


@pytest.fixture(scope="session")
def png_bytes() -> bytes:
    width = height = 16
    raw = b"".join(
        b"\x00" + b"".join(bytes([x * 16, y * 16, 128]) for x in range(width))
        for y in range(height)
    )
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
        + _png_chunk(b"IDAT", zlib.compress(raw))
        + _png_chunk(b"IEND", b"")
    )


@pytest.fixture(scope="session")
def pdf_bytes() -> bytes:
    # The PDF flow excludes the first len(placeholder) bytes of the source from
    # the data hash (as the Provenance API does), so the document must be larger
    # than the placeholder manifest (tens of KB).
    content = b"BT /F1 12 Tf 20 100 Td (SDK test) Tj ET\n" * 2000
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R >>",
        b"<< /Length %d >>\nstream\n" % len(content) + content + b"\nendstream",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for i, obj in enumerate(objects, start=1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % i + obj + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    for off in offsets:
        out += b"%010d 00000 n \n" % off
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (
        len(objects) + 1,
        xref,
    )
    return bytes(out)

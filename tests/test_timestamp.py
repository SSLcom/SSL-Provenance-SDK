"""Timestamps from the Provenance API's signHash route.

The SDK never contacts a TSA: ``signatures/signHash`` returns a token over the
COSE countersignature structure of each signature, which the SDK embeds as
``sigTst2`` (CAWG identity signature directly, the C2PA claim signature by
filling c2pa's reserved padding).
"""

import base64
import io
import json
import pathlib
import wave

import cbor2
import pytest

from conftest import API_ENDPOINT, ROUTE_PREFIX, TOKEN, FakeProvenanceApiSession
from ssl_provenance_sdk import SslProvenanceApi, SslProvenanceApiError, ProvenanceClient, ProvenanceError
from ssl_provenance_sdk import cose
from ssl_provenance_sdk.signer import SslProvenanceSigner
from test_signing import _active, _failures, _read

EXAMPLES = pathlib.Path(__file__).resolve().parent.parent / "examples"


def _success_codes(store):
    results = store.get("validation_results", {}).get("activeManifest", {})
    return {r["code"] for r in results.get("success", [])}


def _all_codes(store):
    results = store.get("validation_results", {}).get("activeManifest", {})
    return {r["code"] for kind in results.values() for r in kind}


@pytest.fixture()
def client(csc, pki):
    return (
        ProvenanceClient(trust_anchors=pki["anchors"])
        .set_api_endpoint(API_ENDPOINT)
        .set_session(csc)
    )


def _sign(client, content_type, asset, cawg=False):
    request = (
        client.new_request()
        .set_access_token(TOKEN)
        .set_c2pa_certificate_id("claim-cred")
        .set_content_type(content_type)
        .set_asset(asset)
    )
    if cawg:
        request.set_cawg_certificate_id("identity-cred")
    return request.sign()


@pytest.fixture(scope="session")
def wav_bytes():
    out = io.BytesIO()
    with wave.open(out, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(8000)
        w.writeframes(b"\0\0" * 800)
    return out.getvalue()


# -- Provenance API routes ----------------------------------------------------------


def test_routes_are_provenance_api(csc, pki):
    api = SslProvenanceApi(TOKEN, API_ENDPOINT + "/", csc)
    assert api.list_credentials("C2PA_L1") == ["claim-cred", "identity-cred"]
    api.get_credential_info("claim-cred")
    assert [path for path, _ in csc.calls] == ["/credentials/list", "/credentials/info"]
    assert csc.calls[0][1] == {"clientData": "C2PA_L1"}


def test_sign_hash_sends_cose_headers_and_returns_timestamps(csc):
    api = SslProvenanceApi(TOKEN, API_ENDPOINT, csc)
    protected = cose.protected_header("es256", [b"cert"])
    h = base64.b64encode(b"\x01" * 32).decode()

    signed = api.sign_hash("claim-cred", "sad", [h], "1.2.840.10045.4.3.2", [protected])

    body = csc.calls[-1][1]
    assert body["coseProtectedHeaders"] == [base64.b64encode(protected).decode()]
    assert len(signed.signatures) == len(signed.timestamps) == 1

    # Without headers the field is not sent at all.
    api.sign_hash("claim-cred", "sad", [h], "1.2.840.10045.4.3.2")
    assert "coseProtectedHeaders" not in csc.calls[-1][1]


def test_sign_hash_rejects_malformed_timestamps():
    class Session:
        def post(self, *args, **kwargs):
            from conftest import FakeResponse

            return FakeResponse(200, {"signatures": ["AA=="], "timestamps": [1]})

    with pytest.raises(SslProvenanceApiError, match="timestamps"):
        SslProvenanceApi(TOKEN, API_ENDPOINT, Session()).sign_hash("c", "s", ["AA=="], "1.2")


# -- COSE helpers ---------------------------------------------------------------------


def test_signature1_protected_header():
    protected = cose.protected_header("es256", [b"cert"])
    tbs = cose.sig_structure("Signature1", protected, b"payload")
    assert cose.signature1_protected_header(tbs) == protected
    assert cose.signature1_protected_header(b"not cbor\xff") is None
    assert cose.signature1_protected_header(cbor2.dumps(["Other", b"", b"", b""])) is None


def test_token_covers_countersign_data(pki):
    data = cose.countersign_data(b"\xa1\x01\x26", b"sig")
    token = pki["tsa"].token(data)
    assert cose.time_stamp_token_covers(token, data)
    assert not cose.time_stamp_token_covers(token, b"sig")
    with pytest.raises(ValueError):
        cose.time_stamp_token_imprint(b"garbage")


def _padded_sign1(protected, signature, pad):
    return cbor2.dumps(
        cbor2.CBORTag(18, [protected, {"pad": bytes(pad)}, None, signature])
    )


@pytest.mark.parametrize("pad", [300, 5000, 10348])
def test_add_sigtst2_keeps_length(pad):
    protected = cose.protected_header("es256", [b"cert"])
    sign1 = _padded_sign1(protected, b"s" * 64, pad)
    manifest = b"head" + sign1 + b"tail"
    token = bytes(range(256)) * 1

    patched = cose.add_sigtst2(manifest, protected, b"s" * 64, token)

    assert len(patched) == len(manifest)
    assert patched.startswith(b"head") and patched.endswith(b"tail")
    value = cbor2.loads(patched[4:-4])
    assert value.value[1]["sigTst2"]["tstTokens"][0]["val"] == token
    assert list(value.value[1]) == ["sigTst2", "pad"]
    assert value.value[3] == b"s" * 64


def test_add_sigtst2_picks_the_matching_signature():
    protected = cose.protected_header("es256", [b"cert"])
    older = _padded_sign1(protected, b"o" * 64, 600)  # same cert, earlier manifest
    claim = _padded_sign1(protected, b"c" * 64, 600)
    manifest = older + claim

    patched = cose.add_sigtst2(manifest, protected, b"c" * 64, b"token")
    assert patched[: len(older)] == older
    assert patched[len(older):] != claim


def test_add_sigtst2_errors():
    protected = cose.protected_header("es256", [b"cert"])
    manifest = _padded_sign1(protected, b"s" * 64, 100)
    with pytest.raises(ValueError, match="does not fit"):
        cose.add_sigtst2(manifest, protected, b"s" * 64, b"t" * 200)
    with pytest.raises(ValueError, match="found 0"):
        cose.add_sigtst2(manifest, protected, b"x" * 64, b"t")


# -- signer ---------------------------------------------------------------------------


def test_identity_signature_embeds_sign_hash_token(pki):
    chain, _ = pki["credentials"]["identity-cred"]
    csc = FakeProvenanceApiSession(pki["credentials"], pki["tsa"])
    signer = SslProvenanceSigner(SslProvenanceApi(TOKEN, API_ENDPOINT, csc), "identity-cred", chain, "1.2.840.10045.4.3.2")

    sign1 = cbor2.loads(signer.identity_signature(cbor2.dumps({"x": 1})))
    protected, unprotected, _, signature = sign1.value
    token = unprotected["sigTst2"]["tstTokens"][0]["val"]
    assert token == signer.last_signature.time_stamp_token
    assert cose.time_stamp_token_covers(token, cose.countersign_data(protected, signature))
    # One signHash call returned both; nothing else was contacted.
    assert [p for p, _ in csc.calls] == ["/credentials/authorize", "/signatures/signHash"]


def test_api_without_cose_timestamps_is_an_error(client, csc, png_bytes):
    csc.timestamp_raw_signature = True
    with pytest.raises(ProvenanceError, match="does not cover the COSE countersignature"):
        _sign(client, "image/png", png_bytes)


# -- end to end -----------------------------------------------------------------------


def _assert_claim_timestamped(store):
    assert _failures(store) == []
    assert _active(store)["signature_info"].get("time")
    assert "timeStamp.validated" in _success_codes(store)
    # The fake TSA is not on a trust list (timeStamp.untrusted); the token must
    # still match the claim signature exactly.
    codes = _all_codes(store)
    assert not codes & {"timeStamp.mismatch", "timeStamp.malformed", "timeStamp.outsideValidity"}, codes


@pytest.mark.parametrize("cawg", [False, True], ids=["claim", "claim+cawg"])
def test_png_claim_timestamp(client, pki, png_bytes, cawg):
    signed = _sign(client, "image/png", png_bytes, cawg)
    _assert_claim_timestamped(_read(pki, "image/png", signed))


def test_jpeg_claim_timestamp(client, pki):
    # The manifest (with its thumbnail) spans several APP11 segments.
    jpeg = (EXAMPLES / "sample.jpg").read_bytes()
    signed = _sign(client, "image/jpeg", jpeg, cawg=True)
    _assert_claim_timestamped(_read(pki, "image/jpeg", signed))


def test_wav_claim_timestamp(client, pki, wav_bytes):
    # No format-specific embedding: the manifest is patched in place.
    signed = _sign(client, "audio/wav", wav_bytes)
    _assert_claim_timestamped(_read(pki, "audio/wav", signed))


def test_resigned_asset_timestamps_the_new_claim(client, pki, png_bytes):
    twice = _sign(client, "image/png", _sign(client, "image/png", png_bytes))
    store = _read(pki, "image/png", twice)
    _assert_claim_timestamped(store)
    assert len(store["manifests"]) == 2
    for manifest in store["manifests"].values():
        assert manifest["signature_info"].get("time")


def test_pdf_sidecar_claim_timestamp(client, pki, pdf_bytes):
    sidecar = _sign(client, "application/pdf", pdf_bytes)
    store = _read(pki, "application/pdf", pdf_bytes, manifest_data=sidecar)
    assert _active(store)["signature_info"].get("time")
    assert "timeStamp.validated" in _success_codes(store)


def test_svg_claim_timestamp(client, pki):
    # SVG carries the manifest base64-encoded in its XML.
    svg = b'<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"><rect width="10" height="10"/></svg>'
    signed = _sign(client, "image/svg+xml", svg)
    _assert_claim_timestamped(_read(pki, "image/svg+xml", signed))

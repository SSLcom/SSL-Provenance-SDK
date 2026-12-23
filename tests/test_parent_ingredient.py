"""Signing a processed asset with the original (or its preserved manifest) as
the parentOf ingredient."""

import base64
import hashlib
import io
import json
import struct

import c2pa
import pytest

import media_samples
from conftest import API_ENDPOINT, TOKEN
from media_samples import JPEG
from test_signing import _active, _failures, _read
from ssl_provenance_sdk import (
    ASSET_HASH_KEY,
    COMPOSITE_WITH_TRAINED_ALGORITHMIC_MEDIA,
    SUPPORTED_MIME_TYPES,
    AiDisclosureUnsupportedError,
    InvalidParentIngredientError,
    InvalidProcessingActionError,
    ProcessingAction,
    ProvenanceClient,
    SignRequest,
)
from ssl_provenance_sdk.media import is_supported

#: Content types c2pa can't embed a manifest into, with or without a parent.
#: The camera-raw types are listed as supported but c2pa 0.91 rejects them;
#: the XML types and application/c2pa aren't assets to embed into.
NOT_EMBEDDABLE = {
    "application/pdf",  # sidecar flow, tested separately
    "application/c2pa",
    "application/x-c2pa-manifest-store",
    "application/xhtml+xml",
    "application/xml",
    "text/xml",
    "image/x-sony-arw",
    "image/x-nikon-nef",
}
EMBEDDABLE = sorted(set(SUPPORTED_MIME_TYPES) - NOT_EMBEDDABLE)


@pytest.fixture()
def client(csc, pki):
    return (
        ProvenanceClient()
        .set_api_endpoint(API_ENDPOINT)
        .set_trust_anchors(pki["anchors"])
        .set_session(csc)
    )


def _request(client):
    return client.new_request().set_access_token(TOKEN).set_c2pa_certificate_id("claim-cred")


@pytest.fixture()
def original(client, png_bytes):
    """A PNG with Content Credentials, standing in for e.g. an AI model's output."""
    return _request(client).set_content_type("image/png").set_asset(png_bytes).sign()


def _manifest_store(png: bytes) -> bytes:
    """The manifest store a PNG carries in its caBX chunk (what a pipeline
    would preserve as an ``application/c2pa`` sidecar before processing)."""
    i = 8
    while i < len(png):
        (length,) = struct.unpack(">I", png[i : i + 4])
        if png[i + 4 : i + 8] == b"caBX":
            return png[i + 8 : i + 8 + length]
        i += 12 + length
    raise AssertionError("no caBX chunk")


def _actions(manifest):
    for a in manifest["assertions"]:
        if a["label"].startswith("c2pa.actions"):
            return [x["action"] for x in a["data"]["actions"]], a["data"]["actions"]
    raise AssertionError("no actions assertion")


def _sha256_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


def _ingredient_assertion(signed: bytes, fmt: str) -> dict:
    """The stored (signed) parent ingredient assertion of the active manifest."""
    reader = c2pa.Reader(fmt, io.BytesIO(signed))
    try:
        store = json.loads(reader.detailed_json())
    finally:
        reader.close()
    assertions = store["manifests"][store["active_manifest"]]["assertion_store"]
    found = [v for k, v in assertions.items() if k.startswith("c2pa.ingredient")]
    assert len(found) == 1
    return found[0]


def _parent_of(manifest):
    parents = [i for i in manifest["ingredients"] if i["relationship"] == "parentOf"]
    assert len(parents) == 1
    return parents[0]


def test_parent_asset_keeps_its_provenance_chain(client, pki, original):
    parent_store = _read(pki, "image/png", original)

    signed = (
        _request(client)
        .set_content_type("image/jpeg")  # transcoded PNG -> JPEG
        .set_asset(JPEG)
        .set_parent_asset(original, "image/png", title="model-output.png")
        .add_processing_action("c2pa.transcoded", "PNG to JPEG")
        .add_processing_action(
            "c2pa.edited",
            digital_source_type="compositeWithTrainedAlgorithmicMedia",
            software_agent={"name": "Upscaler", "version": "2.1"},
            when="2026-12-01T10:00:00Z",
        )
        .add_processing_action("c2pa.resized")
        .add_processing_action("c2pa.cropped")
        .sign()
    )

    store = _read(pki, "image/jpeg", signed)
    assert _failures(store) == []
    assert store["validation_state"] == "Trusted"
    assert len(store["manifests"]) == 2

    manifest = _active(store)
    parent = _parent_of(manifest)
    assert parent["title"] == "model-output.png"
    assert parent["active_manifest"] == parent_store["active_manifest"]

    names, actions = _actions(manifest)
    assert names == [
        "c2pa.opened", "c2pa.transcoded", "c2pa.edited", "c2pa.resized", "c2pa.cropped"
    ]
    # Every action references the parent ingredient (by its hashed URI).
    opened_ref = actions[0]["parameters"]["ingredients"]
    assert len(opened_ref) == 1
    for action in actions[1:]:
        assert action["parameters"]["ingredients"] == opened_ref
        assert "ingredientIds" not in action["parameters"]
    assert actions[1]["description"] == "PNG to JPEG"
    assert "softwareAgent" not in actions[1]
    assert "digitalSourceType" not in actions[1]
    assert actions[2]["digitalSourceType"] == COMPOSITE_WITH_TRAINED_ALGORITHMIC_MEDIA
    assert actions[2]["softwareAgent"] == {"name": "Upscaler", "version": "2.1"}
    assert actions[2]["when"] == "2026-12-01T10:00:00Z"

    # The original's hash is part of the signed ingredient assertion.
    assert parent["metadata"][ASSET_HASH_KEY] == {"alg": "sha256", "hash": _sha256_b64(original)}


def test_parent_asset_without_manifest_records_its_hash(client, pki, png_bytes):
    signed = (
        _request(client)
        .set_content_type("image/jpeg")
        .set_asset(JPEG)
        .set_parent_asset(io.BytesIO(png_bytes), "image/png")  # a stream
        .add_processing_action("c2pa.transcoded")
        .sign()
    )
    store = _read(pki, "image/jpeg", signed)
    assert _failures(store) == []
    assert len(store["manifests"]) == 1
    parent = _parent_of(_active(store))
    assert parent["title"] == "image/png"
    assert "active_manifest" not in parent

    expected = {"alg": "sha256", "hash": _sha256_b64(png_bytes)}
    assert parent["metadata"][ASSET_HASH_KEY] == expected
    # Recorded in the signed c2pa.ingredient assertion itself.
    assertion = _ingredient_assertion(signed, "image/jpeg")
    assert assertion["relationship"] == "parentOf"
    assert assertion["metadata"][ASSET_HASH_KEY] == expected


def test_parent_manifest_keeps_its_provenance_chain(client, pki, original):
    parent_store = _read(pki, "image/png", original)

    signed = (
        _request(client)
        .set_content_type("image/jpeg")
        .set_asset(JPEG)
        .set_parent_manifest(io.BytesIO(_manifest_store(original)))  # a stream
        .add_processing_action("c2pa.transcoded")
        .sign()
    )

    store = _read(pki, "image/jpeg", signed)
    assert _failures(store) == []
    assert store["validation_state"] == "Trusted"
    assert parent_store["active_manifest"] in store["manifests"]

    parent = _parent_of(_active(store))
    assert parent["format"] == "application/c2pa"
    assert parent["active_manifest"] == parent_store["active_manifest"]
    # The store alone can't be checked against the original asset's hash;
    # that check is not reported as a failure of the parent.
    codes = [f["code"] for f in parent["validation_results"]["activeManifest"]["failure"]]
    assert "assertion.dataHash.mismatch" not in codes
    names, actions = _actions(_active(store))
    assert names == ["c2pa.opened", "c2pa.transcoded"]
    assert actions[1]["parameters"]["ingredients"] == actions[0]["parameters"]["ingredients"]
    # Only the original asset's hash can be recorded, not a bare store's.
    assert ASSET_HASH_KEY not in (parent.get("metadata") or {})


@pytest.mark.parametrize("parent", ["asset", "manifest"])
def test_processed_asset_with_its_own_manifest_is_refused(client, csc, original, png_bytes, parent):
    kept = _request(client).set_content_type("image/png").set_asset(png_bytes).sign()
    calls = len(csc.calls)
    req = _request(client).set_content_type("image/png").set_asset(kept)
    if parent == "asset":
        req.set_parent_asset(original, "image/png")
    else:
        req.set_parent_manifest(_manifest_store(original))
    with pytest.raises(InvalidParentIngredientError, match="already carries its own C2PA manifest"):
        req.sign()
    assert len(csc.calls) == calls  # refused before any call to SSL.com


def test_pdf_sidecar_with_parent_manifest(client, pki, original, pdf_bytes):
    # The PDF flow excludes the first len(manifest) bytes from the data hash,
    # so the PDF must be larger than the manifest, which now carries the
    # parent's store (thumbnails included): pad past it after %%EOF.
    pdf = pdf_bytes + b"\n%" + b"x" * 200_000 + b"\n"
    sidecar = (
        _request(client)
        .set_content_type("application/pdf")
        .set_asset(pdf)
        .set_parent_manifest(_manifest_store(original), title="source")
        .add_processing_action("c2pa.converted")
        .sign()
    )
    store = _read(pki, "application/pdf", pdf, sidecar)
    # The sidecar flow's data-hash exclusion reads back as a mismatch on its
    # own (as in test_signing.test_sign_pdf_returns_sidecar); nothing else fails.
    codes = {f["code"] for f in _failures(store)}
    assert codes <= {"assertion.dataHash.mismatch"}
    parent = _parent_of(_active(store))
    assert parent["title"] == "source"
    assert parent["active_manifest"] == _read(pki, "image/png", original)["active_manifest"]


def test_unreadable_parent_manifest(client, csc):
    calls = len(csc.calls)
    with pytest.raises(InvalidParentIngredientError, match="not a readable C2PA manifest store"):
        (
            _request(client)
            .set_content_type("image/jpeg")
            .set_asset(JPEG)
            .set_parent_manifest(b"not a manifest store")
            .sign()
        )
    assert len(csc.calls) == calls


@pytest.mark.parametrize(
    "data, content_type",
    [
        (b"not a png at all", "image/png"),
        (JPEG[:200], "image/jpeg"),  # truncated
        (JPEG, "image/png"),  # wrong content type
        (b"<svg", "image/svg+xml"),
    ],
)
def test_unreadable_parent_asset(client, csc, data, content_type):
    calls = len(csc.calls)
    with pytest.raises(InvalidParentIngredientError, match="can't be read as"):
        (
            _request(client)
            .set_content_type("image/jpeg")
            .set_asset(JPEG)
            .set_parent_asset(data, content_type)
            .sign()
        )
    assert len(csc.calls) == calls


def test_parent_manifest_without_active_manifest(client, original):
    store = _manifest_store(original)
    # A JUMBF superbox holding only its description box: a store with no manifests.
    desc = store[8:8 + struct.unpack(">I", store[8:12])[0]]
    empty = struct.pack(">I", 8 + len(desc)) + b"jumb" + desc
    with pytest.raises(InvalidParentIngredientError):
        (
            _request(client)
            .set_content_type("image/jpeg")
            .set_asset(JPEG)
            .set_parent_manifest(empty)
            .sign()
        )


def test_only_hashes_leave_the_environment(client, csc, png_bytes):
    """The parent is processed locally: neither its bytes nor the asset's
    are in any request to SSL.com, only hashes to sign."""
    marker = b"PARENT-ONLY-MARKER-" * 8
    parent = png_bytes[:-12] + struct.pack(">I", len(marker)) + b"tEXt" + marker + b"\0\0\0\0" + png_bytes[-12:]
    calls = len(csc.calls)
    (
        _request(client)
        .set_content_type("image/jpeg")
        .set_asset(JPEG)
        .set_parent_asset(parent, "image/png")
        .add_processing_action("c2pa.transcoded")
        .sign()
    )
    sent = csc.calls[calls:]
    assert sent
    parent_b64 = base64.b64encode(parent).decode()
    for path, body in sent:
        text = json.dumps(body)
        assert "PARENT-ONLY-MARKER" not in text
        assert parent_b64[:64] not in text
        assert len(text) < 16_384  # ids and hashes, not media
    assert {path for path, _ in sent} <= {
        "/credentials/info", "/credentials/authorize", "/signatures/signHash"
    }
    sign_hash = [body for path, body in sent if path == "/signatures/signHash"]
    for body in sign_hash:
        assert all(len(base64.b64decode(h)) in (32, 48, 64) for h in body["hash"])


@pytest.mark.parametrize("content_type", EMBEDDABLE)
def test_every_format_with_a_parent(client, pki, original, content_type):
    asset = media_samples.SAMPLES[content_type]()
    signed = (
        _request(client)
        .set_content_type(content_type)
        .set_asset(asset)
        .set_parent_asset(original, "image/png")
        .add_processing_action("c2pa.transcoded")
        .sign()
    )
    store = _read(pki, content_type, signed)
    assert _failures(store) == []
    assert len(store["manifests"]) == 2
    parent = _parent_of(_active(store))
    assert parent["metadata"][ASSET_HASH_KEY]["hash"] == _sha256_b64(original)
    assert _actions(_active(store))[0] == ["c2pa.opened", "c2pa.transcoded"]


@pytest.mark.parametrize("content_type", EMBEDDABLE)
def test_every_format_as_the_parent(client, pki, content_type):
    original = media_samples.SAMPLES[content_type]()
    signed = (
        _request(client)
        .set_content_type("image/jpeg")
        .set_asset(JPEG)
        .set_parent_asset(original, content_type)
        .add_processing_action("c2pa.transcoded")
        .sign()
    )
    store = _read(pki, "image/jpeg", signed)
    assert _failures(store) == []
    parent = _parent_of(_active(store))
    assert parent["metadata"][ASSET_HASH_KEY]["hash"] == _sha256_b64(original)


def test_samples_cover_every_embeddable_format():
    assert set(EMBEDDABLE) <= set(media_samples.SAMPLES)
    assert all(is_supported(t) for t in media_samples.SAMPLES)


# -- validation (no signing) -------------------------------------------------


def _base():
    return (
        SignRequest()
        .set_access_token("token")
        .set_c2pa_certificate_id("cred-1")
        .set_content_type("image/jpeg")
        .set_asset(b"\xff\xd8\xff")
    )


def test_processing_actions_need_a_parent():
    with pytest.raises(InvalidParentIngredientError, match="require a parent"):
        _base().add_processing_action("c2pa.resized").validate()


def test_unknown_processing_action():
    with pytest.raises(InvalidProcessingActionError, match="unsupported action 'c2pa.created'"):
        _base().add_processing_action("c2pa.created")


@pytest.mark.parametrize(
    "kwargs, match",
    [
        ({"description": " "}, "description must not be empty"),
        ({"digital_source_type": "aiGenerated"}, "unknown digitalSourceType"),
        ({"software_agent": {"version": "1"}}, "softwareAgent.name is required"),
        ({"software_agent": {"name": "x", "bad key": "v"}}, "namespaced extension key"),
        ({"when": "yesterday"}, "RFC 3339"),
    ],
)
def test_invalid_processing_action_fields(kwargs, match):
    with pytest.raises(InvalidProcessingActionError, match=match):
        _base().add_processing_action("c2pa.cropped", **kwargs)


@pytest.mark.parametrize(
    "value",
    [
        "compositeWithTrainedAlgorithmicMedia",
        COMPOSITE_WITH_TRAINED_ALGORITHMIC_MEDIA,
        "https://cv.iptc.org/newscodes/digitalsourcetype/compositeWithTrainedAlgorithmicMedia",
    ],
)
def test_digital_source_type_forms(value):
    action = ProcessingAction.create("c2pa.edited", digital_source_type=value)
    assert action.digital_source_type == COMPOSITE_WITH_TRAINED_ALGORITHMIC_MEDIA


def test_processing_action_references_the_parent():
    plan = (
        _base()
        .set_parent_asset(b"x", "image/png")
        .add_processing_action("c2pa.resized", "to 1080p", "minorHumanEdits", "ffmpeg")
        .validate()
    )
    assert plan.parent.actions == [
        {
            "action": "c2pa.resized",
            "softwareAgent": {"name": "ffmpeg"},
            "digitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/minorHumanEdits",
            "description": "to 1080p",
            "parameters": {"ingredientIds": ["original-asset"]},
        }
    ]


@pytest.mark.parametrize(
    "content_type, match",
    [(None, "content type is required"), ("text/plain", "unsupported parent")],
)
def test_parent_asset_content_type(content_type, match):
    with pytest.raises(InvalidParentIngredientError, match=match):
        _base().set_parent_asset(b"x", content_type).validate()


def test_empty_parent():
    with pytest.raises(InvalidParentIngredientError, match="empty"):
        _base().set_parent_manifest(b"").validate()


@pytest.mark.parametrize("parent", ["asset", "manifest"])
def test_parent_and_ai_disclosure_conflict(parent):
    req = _base().set_ai_disclosure("Model X")
    if parent == "asset":
        req.set_parent_asset(b"x", "image/png")
    else:
        req.set_parent_manifest(b"x")
    with pytest.raises(AiDisclosureUnsupportedError, match="c2pa.created action can't be used"):
        req.validate()


def test_parent_stream_and_type_checks():
    req = _base().set_parent_asset(io.BytesIO(b"abc"), "image/png")
    assert req.parent == b"abc"
    with pytest.raises(TypeError, match="binary mode"):
        _base().set_parent_asset(io.StringIO("abc"), "image/png")
    with pytest.raises(TypeError, match="bytes or a binary stream"):
        _base().set_parent_manifest("a path")


def test_application_c2pa_parent_asset_is_a_manifest():
    plan = _base().set_parent_asset(b"x", "application/c2pa").validate()
    assert plan.parent.is_manifest


def test_parent_setters_replace_and_clear():
    req = _base().set_parent_asset(b"asset", "video/quicktime")
    plan = req.validate()
    assert plan.parent.format == "video/quicktime"
    assert plan.parent.title == "video/quicktime"

    req.set_parent_manifest(b"store")
    assert req.parent == b"store"
    assert req.parent_content_type == "application/c2pa"

    req.set_parent_manifest(None)
    assert req.parent is None
    assert req.validate().parent is None


def test_parent_asset_uses_c2pa_format():
    plan = _base().set_parent_asset(b"x", "audio/mp4; codecs=mp4a").validate()
    assert plan.parent.format == "video/mp4"


def test_set_processing_actions_replaces():
    req = _base().add_processing_action("c2pa.cropped").set_processing_actions(
        ["c2pa.transcoded", ProcessingAction.create("c2pa.edited", "trimmed")]
    )
    assert [a.action for a in req.processing_actions] == ["c2pa.transcoded", "c2pa.edited"]
    assert req.processing_actions[1].description == "trimmed"

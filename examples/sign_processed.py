"""Sign a processed asset (transcoded, re-encoded, resized, trimmed, cropped)
while keeping the original's provenance chain, using the SSL.com Provenance API.

Processing usually strips Content Credentials. Supplying the original asset, or
its separately preserved C2PA manifest store, records it as the parentOf
ingredient, so its manifest (for example an AI model provider's) stays in the
chain.

Usage:
    python examples/sign_processed.py

Edit the values at the top of main() first; nothing is read from the
environment.
"""

import logging
import sys
from pathlib import Path

from ssl_provenance_sdk import ProvenanceClient, ProvenanceError, get_access_token

HERE = Path(__file__).parent


def main() -> int:
    environment = "production"
    username = "YOUR_ESIGNER_USERNAME"
    password = "YOUR_ESIGNER_PASSWORD"
    client_id = "YOUR_OAUTH_CLIENT_ID"
    client_secret = "YOUR_OAUTH_CLIENT_SECRET"
    credential_id = "983da863-ce7f-42b5-b227-c9076c7b34af"  # default SSL Provenance API C2PA certificate

    # The processed asset to sign.
    content_type = "image/jpeg"
    processed_asset_path = HERE / "sample.jpg"
    signed_asset_path = HERE / "signed-processed.jpg"

    # The original it was produced from, e.g. an AI model's output with
    # Content Credentials. Set original_manifest_path instead when only the
    # original's manifest store (.c2pa) was kept. Neither is sent to SSL.com:
    # only the hash to sign is.
    original_asset_path = HERE / "signed_simple.jpg"  # replace with your original
    original_content_type = "image/jpeg"
    original_manifest_path = None  # e.g. HERE / "original.c2pa"

    logging.basicConfig(level=logging.INFO)
    client = ProvenanceClient(environment)

    try:
        token = get_access_token(
            username, password, client_id, client_secret, client.oauth_token_url
        )
    except ProvenanceError as e:
        print(f"could not get an access token ({e.status_code}): {e}", file=sys.stderr)
        return 1

    request = (
        client.new_request()
        .set_access_token(token)
        .set_c2pa_certificate_id(credential_id)
        .set_content_type(content_type)
        .set_asset(processed_asset_path.read_bytes())
    )
    try:
        if original_manifest_path is not None:
            with open(original_manifest_path, "rb") as manifest:
                request.set_parent_manifest(manifest)
        else:
            with open(original_asset_path, "rb") as original:
                request.set_parent_asset(
                    original, original_content_type, title=original_asset_path.name
                )

        # How the processed asset was derived from the original, in order.
        # Each action references the original (the parentOf ingredient).
        request.add_processing_action("c2pa.transcoded", "Re-encoded as JPEG")
        request.add_processing_action("c2pa.resized", "Scaled to 1024 px wide")
        request.add_processing_action("c2pa.cropped", "Cropped to 16:9")
        # Content modified with generative AI: say so with a digital source type.
        request.add_processing_action(
            "c2pa.edited",
            "Background extended with generative fill",
            digital_source_type="compositeWithTrainedAlgorithmicMedia",
            software_agent={"name": "Example Outpainter", "version": "1.0"},
        )

        signed = request.sign()
    except ProvenanceError as e:
        print(f"signing failed ({e.status_code}): {e}", file=sys.stderr)
        return 1

    signed_asset_path.write_bytes(signed)
    print(f"wrote signed asset ({len(signed)} bytes) to {signed_asset_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

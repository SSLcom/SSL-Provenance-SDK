"""Manifest definitions and c2pa settings."""

from __future__ import annotations

import base64
import copy
import json
from typing import TYPE_CHECKING, Optional, Sequence

if TYPE_CHECKING:
    from .ai_disclosure import AiDisclosure

CLAIM_GENERATOR_NAME = "SSL Provenance API"
CLAIM_GENERATOR_VERSION = "1.0.0"

#: Label assigned to the parent ingredient captured from a manifest-less asset,
#: and referenced by ``parameters.ingredientIds`` in :data:`MANIFEST_JSON`'s
#: ``c2pa.opened`` action. Keep the two in sync.
OPENED_INGREDIENT_ID = "original-asset"

#: Manifest definition used when the incoming asset does **not** carry a manifest.
#:
#: Instead of declaring a ``c2pa.created`` action, the incoming asset is captured
#: as a ``parentOf`` ingredient (added via ``Builder.add_ingredient_from_stream``,
#: which records its title, format, instance ID, a thumbnail and any manifest
#: store it carries) and a ``c2pa.opened`` action references that ingredient.
#:
#: ``parameters.ingredientIds`` is a temporary linking field: c2pa matches each id
#: against the ingredient's ``label`` and rewrites it to the ingredient
#: assertion's hashed URI in ``parameters.ingredients`` at sign time.
MANIFEST_JSON: dict = {
    "claim_generator_info": [
        {"name": CLAIM_GENERATOR_NAME, "version": CLAIM_GENERATOR_VERSION}
    ],
    "assertions": [
        {
            "label": "c2pa.actions",
            "data": {
                "actions": [
                    {
                        "action": "c2pa.opened",
                        "softwareAgent": {
                            "name": CLAIM_GENERATOR_NAME,
                            "version": CLAIM_GENERATOR_VERSION,
                        },
                        "parameters": {"ingredientIds": [OPENED_INGREDIENT_ID]},
                    }
                ]
            },
            "created": True,
        }
    ],
}

#: Manifest definition used when the incoming asset already carries a manifest.
#:
#: No ``c2pa.created``/``c2pa.opened`` action is declared here: combined with the
#: ``EDIT`` builder intent, c2pa captures the source asset as a parent ingredient
#: (preserving its existing manifest store) and auto-adds a ``c2pa.opened``
#: action tied to that parent.
MANIFEST_JSON_EDIT: dict = {
    "claim_generator_info": [
        {"name": CLAIM_GENERATOR_NAME, "version": CLAIM_GENERATOR_VERSION}
    ],
}


def ai_generated_manifest(ai: "AiDisclosure") -> dict:
    """Manifest definition declaring the asset as AI-generated.

    A single ``c2pa.created`` action with ``digitalSourceType``
    ``trainedAlgorithmicMedia``, the AI tool as ``softwareAgent`` (distinct
    from the claim generator, this SDK) and ``description``, plus
    ``allActionsIncluded: true``. No ingredient goes with it: the asset is the
    AI output itself. Because a ``c2pa.created`` action is present, c2pa adds
    no created/opened action of its own. ``ai`` must have ``when`` resolved
    (:meth:`AiDisclosure.resolved`).
    """
    return {
        "claim_generator_info": [
            {"name": CLAIM_GENERATOR_NAME, "version": CLAIM_GENERATOR_VERSION}
        ],
        "assertions": [
            {
                "label": "c2pa.actions",
                "data": {"actions": [ai.to_action()], "allActionsIncluded": True},
                "created": True,
            }
        ],
    }


#: Key, in the parent ingredient's assertion ``metadata``, of the original
#: asset's hash: ``{"alg": "sha256", "hash": "<base64 SHA-256 of the file>"}``.
#: C2PA ingredient v3 has no field for the hash of an ingredient's bytes short
#: of embedding them, so it is recorded as a namespaced metadata entry, covered
#: by the claim signature like the rest of the ingredient assertion.
ASSET_HASH_KEY = "com.ssl.assetHash"


def derived_manifest(processing_actions: Sequence[dict]) -> dict:
    """Manifest definition for an asset produced by processing a supplied
    parent (transcoding, re-encoding, resizing, trimming, cropping...).

    Like :data:`MANIFEST_JSON`, the first action is ``c2pa.opened`` on the
    ``parentOf`` ingredient (the original asset, or its preserved manifest),
    so the original's manifest store, e.g. an AI model provider's manifest,
    stays in the provenance chain. ``processing_actions`` (C2PA action maps,
    see :meth:`~ssl_provenance_sdk.processing.ProcessingAction.to_action`)
    follow it, in order.
    """
    definition = copy.deepcopy(MANIFEST_JSON)
    actions = definition["assertions"][0]["data"]["actions"]
    actions.extend(copy.deepcopy(list(processing_actions)))
    return definition


def parent_ingredient_json(
    title: str, format: str, asset_sha256: Optional[bytes] = None
) -> dict:
    """JSON definition for the parent ingredient. The asset bytes are supplied
    separately to ``Builder.add_ingredient_from_stream``, which carries over
    any manifest store they hold.

    ``label`` links the ingredient to the actions' ``ingredientIds``.
    ``asset_sha256``, the SHA-256 digest of the original file, is recorded
    under :data:`ASSET_HASH_KEY` in the ingredient's ``metadata``.
    """
    ingredient = {
        "title": title,
        "format": format,
        "relationship": "parentOf",
        "label": OPENED_INGREDIENT_ID,
    }
    if asset_sha256 is not None:
        ingredient["metadata"] = {
            ASSET_HASH_KEY: {
                "alg": "sha256",
                "hash": base64.b64encode(asset_sha256).decode("ascii"),
            }
        }
    return ingredient


def manifest_definition(base: dict, custom_assertions: Sequence[dict]) -> dict:
    """Append caller-supplied assertions to one of this module's manifest
    definitions, returning the definition handed to the c2pa ``Builder``.

    :data:`MANIFEST_JSON_EDIT` declares no ``assertions`` list, so one is created
    when needed. Custom assertions go last, after anything the base declares.
    """
    definition = copy.deepcopy(base)
    if not custom_assertions:
        return definition

    existing = definition.pop("assertions", None)
    assertions = existing if isinstance(existing, list) else []
    assertions.extend(copy.deepcopy(list(custom_assertions)))
    definition["assertions"] = assertions
    return definition


#: Extended key usage (EKU) OIDs accepted in addition to the standard C2PA
#: id-kp-documentSigning OID: MS document signing, Adobe signing, and
#: id-kp-timeStamping.
TRUST_CONFIG_EKUS = "1.3.6.1.4.1.311.10.3.12\n1.2.840.113583.1.1.5\n1.3.6.1.5.5.7.3.8"

#: Auto-generated assertions forced into the claim's ``created_assertions``
#: rather than ``gathered_assertions``. c2pa hardcodes the auto thumbnail and
#: auto actions assertions (and dynamic assertions such as ``cawg.identity``) as
#: gathered unless listed here. Labels are matched against the base label (the
#: ``.vN`` version and ``__N`` instance suffixes are stripped before comparing).
CREATED_ASSERTION_LABELS = (
    "c2pa.thumbnail.claim",
    "c2pa.actions",
    "c2pa.thumbnail.ingredient",
    "c2pa.ingredient",
    "cawg.identity",
)


def build_c2pa_settings(trust_anchors: Optional[str]) -> dict:
    """Build the c2pa settings applied to every signing operation.

    ``trust.trust_anchors``, when present, is the official C2PA trust-list PEM
    bundle supplied by the caller; it lets the edit path validate the
    certificate chains of a manifest already carried by the incoming asset.
    ``trust.trust_config`` admits MS document signing and Adobe signing EKUs.
    ``verify.verify_after_sign`` is disabled so the freshly signed chain is not
    re-checked.
    """
    trust: dict = {"trust_config": TRUST_CONFIG_EKUS}
    if trust_anchors is not None:
        trust["trust_anchors"] = trust_anchors
    return {
        "trust": trust,
        "verify": {"verify_after_sign": False},
        "builder": {"created_assertion_labels": list(CREATED_ASSERTION_LABELS)},
    }


def build_c2pa_settings_json(trust_anchors: Optional[str]) -> str:
    return json.dumps(build_c2pa_settings(trust_anchors))


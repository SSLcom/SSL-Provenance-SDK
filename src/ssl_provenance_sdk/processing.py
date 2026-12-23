"""Actions describing how a derived asset was produced from its parent.

When a processed asset (transcoded, re-encoded, resized, trimmed, cropped...)
is signed with its original as the ``parentOf`` ingredient
(:meth:`~ssl_provenance_sdk.client.SignRequest.set_parent_asset` or
:meth:`~ssl_provenance_sdk.client.SignRequest.set_parent_manifest`), the
manifest opens with a ``c2pa.opened`` action on the parent, followed by the
caller's processing actions. Each one references the parent ingredient and may
carry a ``digitalSourceType`` (e.g. ``compositeWithTrainedAlgorithmicMedia``
for AI-modified content), a ``softwareAgent`` naming the processing tool, a
``description`` and a ``when``.

The strings, ``softwareAgent`` and ``when`` are validated with the same rules
as an AI disclosure (:mod:`ssl_provenance_sdk.ai_disclosure`). The values are
signer-asserted: the SDK can't check how the asset was produced.
"""

from __future__ import annotations

import datetime as _dt
from dataclasses import dataclass
from typing import Any, Dict, Mapping, Optional, Union

from . import ai_disclosure as _ai
from .errors import InvalidAiDisclosureError, InvalidProcessingActionError

#: C2PA standard actions accepted as processing actions. They describe
#: deriving an asset from an existing one; trimming a clip is ``c2pa.edited``.
PROCESSING_ACTIONS = (
    "c2pa.transcoded",
    "c2pa.edited",
    "c2pa.resized",
    "c2pa.cropped",
    "c2pa.converted",
    "c2pa.repackaged",
    "c2pa.orientation",
    "c2pa.color_adjustments",
    "c2pa.filtered",
    "c2pa.watermarked",
    "c2pa.edited.metadata",
)

#: Namespace of the IPTC digital source type vocabulary that C2PA uses.
IPTC_DIGITAL_SOURCE_TYPE = "http://cv.iptc.org/newscodes/digitalsourcetype/"

#: IPTC digital source type terms accepted for ``digitalSourceType``, by name
#: or as the full IPTC URI.
DIGITAL_SOURCE_TYPES = (
    "digitalCapture",
    "computationalCapture",
    "negativeFilm",
    "positiveFilm",
    "print",
    "humanEdits",
    "minorHumanEdits",
    "compositeCapture",
    "algorithmicallyEnhanced",
    "dataDrivenMedia",
    "digitalArt",
    "digitalCreation",
    "virtualRecording",
    "compositeSynthetic",
    "trainedAlgorithmicMedia",
    "compositeWithTrainedAlgorithmicMedia",
    "algorithmicMedia",
    "screenCapture",
)

#: IPTC term for content modified or composited with generative AI.
COMPOSITE_WITH_TRAINED_ALGORITHMIC_MEDIA = (
    IPTC_DIGITAL_SOURCE_TYPE + "compositeWithTrainedAlgorithmicMedia"
)


def digital_source_type_uri(value: str) -> str:
    """The full IPTC URI for ``value``, given as a term name
    (``compositeWithTrainedAlgorithmicMedia``) or as the URI itself. Raises
    :class:`InvalidProcessingActionError` for anything else."""
    if not isinstance(value, str):
        raise InvalidProcessingActionError("digitalSourceType must be a string")
    term = value.strip()
    if term.startswith(IPTC_DIGITAL_SOURCE_TYPE):
        term = term[len(IPTC_DIGITAL_SOURCE_TYPE):]
    elif term.startswith("https://cv.iptc.org/newscodes/digitalsourcetype/"):
        term = term.rsplit("/", 1)[1]
    if term not in DIGITAL_SOURCE_TYPES:
        raise InvalidProcessingActionError(
            f"unknown digitalSourceType {value!r}; use an IPTC digital source type "
            f"such as {DIGITAL_SOURCE_TYPES[15]}"
        )
    return IPTC_DIGITAL_SOURCE_TYPE + term


@dataclass(frozen=True)
class ProcessingAction:
    """A validated processing action. Build it with :meth:`create`."""

    action: str
    description: Optional[str] = None
    digital_source_type: Optional[str] = None
    software_agent: Optional[Dict[str, str]] = None
    when: Optional[str] = None

    @classmethod
    def create(
        cls,
        action: str,
        description: Optional[str] = None,
        digital_source_type: Optional[str] = None,
        software_agent: Union[str, Mapping[str, Any], None] = None,
        when: Union[str, _dt.datetime, None] = None,
    ) -> "ProcessingAction":
        """Validate the inputs.

        ``action`` is one of :data:`PROCESSING_ACTIONS`. ``digital_source_type``
        is an IPTC term or URI (:data:`DIGITAL_SOURCE_TYPES`).
        ``software_agent`` names the processing tool, as a name or a mapping
        with ``name``, optional ``version`` and namespaced extension keys.
        ``when`` is an RFC 3339 string or a timezone-aware ``datetime``. Raises
        :class:`InvalidProcessingActionError`.
        """
        if not isinstance(action, str) or action not in PROCESSING_ACTIONS:
            raise InvalidProcessingActionError(
                f"unsupported action {action!r}; use one of " + ", ".join(PROCESSING_ACTIONS)
            )
        try:
            if description is not None:
                _ai._validate_string("description", description)
            agent = None
            if software_agent is not None:
                if isinstance(software_agent, str):
                    software_agent = {"name": software_agent}
                agent = _ai._validate_software_agent(software_agent)
            stamp = None if when is None else _ai._normalize_when(when)
        except InvalidAiDisclosureError as e:
            reason = str(e).removeprefix("Invalid AI disclosure: ")
            raise InvalidProcessingActionError(f"{action}: {reason}") from None
        source = None
        if digital_source_type is not None:
            source = digital_source_type_uri(digital_source_type)
        return cls(action, description, source, agent, stamp)

    def to_action(self, ingredient_id: str) -> dict:
        """The C2PA action, referencing the parent ingredient by its label.

        c2pa replaces ``parameters.ingredientIds`` with the ingredient
        assertion's hashed URI (``parameters.ingredients``) at signing time."""
        out: dict = {"action": self.action}
        if self.when is not None:
            out["when"] = self.when
        if self.software_agent is not None:
            out["softwareAgent"] = dict(self.software_agent)
        if self.digital_source_type is not None:
            out["digitalSourceType"] = self.digital_source_type
        if self.description is not None:
            out["description"] = self.description
        out["parameters"] = {"ingredientIds": [ingredient_id]}
        return out

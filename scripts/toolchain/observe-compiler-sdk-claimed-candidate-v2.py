#!/usr/bin/env python3
"""Read-only observation of a closed dispatch-claim candidate.

This component checks structural joins and observes the exact private draft,
tag and fixed-name claim asset. It does not authenticate the original start or
dispatcher, and claim bytes or their structural validity are not proof of
either signature. A native caller must independently authenticate the start,
dispatcher and actual native event, then provide durable exclusive
consumption before treating any observation as input to qualification.

No workflow invokes this module. Its result is deliberately metadata-only; it
is neither release qualification nor dispatch authority.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path


HERE = Path(__file__).resolve().parent
SCHEMA = "aros-toolchains-claimed-candidate-observation-v2"
ASSURANCE = "metadata-observation-only-not-dispatch-authority"


SPEC = importlib.util.spec_from_file_location(
    "observe_claim_upload_primitive",
    HERE / "compiler-sdk-claim-upload-v2.py",
)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("claim observation dependency is unavailable")
UPLOAD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(UPLOAD)
CLAIM = UPLOAD.CLAIM
START = CLAIM.START


def _release_snapshot(value: object, *, tag: dict, draft: dict,
                      expected_asset_id: int, claim_raw: bytes) -> dict:
    START.require(type(value) is dict,
                  "claim draft metadata is not an object")
    identifier = value.get("id")
    START.require(type(identifier) is int and identifier == draft["id"]
                  and value.get("tag_name") == tag["name"]
                  and value.get("target_commitish") == tag["commit"]
                  and value.get("draft") is True
                  and value.get("prerelease") is False
                  and value.get("immutable") is False,
                  "claim draft is not the exact private stable candidate")
    assets = value.get("assets")
    START.require(type(assets) is list and len(assets) == 1,
                  "claim draft does not have exactly one closed asset")
    asset = UPLOAD.validate_asset(assets[0], claim_raw)
    START.require(asset["id"] == expected_asset_id,
                  "claim asset ID differs from the independently selected numeric ID")
    return {
        "id": identifier,
        "tag_name": tag["name"],
        "target_commitish": tag["commit"],
        "asset": asset,
    }


def _observe_draft_pair(tag: dict, draft: dict, *, expected_asset_id: int,
                        claim_raw: bytes) -> dict:
    repository = START.ADMISSION.REPOSITORY
    numeric = START.ADMISSION.api(f"repos/{repository}/releases/{draft['id']}")
    by_tag = START.ADMISSION.api(f"repos/{repository}/releases/tags/{tag['name']}")
    selected = _release_snapshot(
        numeric, tag=tag, draft=draft, expected_asset_id=expected_asset_id,
        claim_raw=claim_raw,
    )
    named = _release_snapshot(
        by_tag, tag=tag, draft=draft, expected_asset_id=expected_asset_id,
        claim_raw=claim_raw,
    )
    START.require(selected == named,
                  "numeric and tag release lookups select different claim drafts")
    return selected


def observe_claimed_candidate_metadata_only(
    claim_raw: bytes,
    start_record_bytes: bytes,
    start_bundle_bytes: bytes,
    *,
    source_context: dict,
    dispatcher_context: dict,
    dispatcher_job: dict,
    dispatcher_event: str,
    trigger_context: dict,
    expected_asset_id: int,
) -> dict:
    """Validate selected claim joins and observe its exact remote byte closure.

    `expected_asset_id` must be selected independently by the caller; it is
    not embedded in the claim codec. The caller also remains responsible for
    authenticating the signed start, dispatcher identity/signature and actual
    native event. This function performs no upload, dispatch or mutation.
    """
    selected = CLAIM.validate_claim(
        claim_raw, start_record_bytes, start_bundle_bytes,
        source_context=source_context,
        dispatcher_context=dispatcher_context,
        dispatcher_job=dispatcher_job,
        dispatcher_event=dispatcher_event,
        trigger_context=trigger_context,
    )
    START.positive(expected_asset_id, "independently selected claim asset ID")
    tag = selected["candidate"]["tag"]
    draft = selected["candidate"]["draft"]
    repository = START.ADMISSION.REPOSITORY

    START.ADMISSION.require_active_repository()
    START.observe_tag(tag)
    before = _observe_draft_pair(
        tag, draft, expected_asset_id=expected_asset_id, claim_raw=claim_raw,
    )

    status, observed_bytes = UPLOAD.gh_response(
        [f"repos/{repository}/releases/assets/{expected_asset_id}", "--method", "GET",
         "-H", "Accept: application/octet-stream"],
        "claim candidate numeric byte readback",
    )
    START.require(status == 200 and observed_bytes == claim_raw,
                  "claim candidate numeric byte readback differs from the selected claim")

    # The byte read is a point-in-time observation. Close it against changed
    # tags, drafts or assets before returning even this metadata-only result.
    START.ADMISSION.require_active_repository()
    START.observe_tag(tag)
    after = _observe_draft_pair(
        tag, draft, expected_asset_id=expected_asset_id, claim_raw=claim_raw,
    )
    START.require(after == before,
                  "claim candidate tag, draft or asset closure changed during readback")

    return {
        "schema": SCHEMA,
        "assurance": ASSURANCE,
        "metadata_observation": {
            "tag_name": tag["name"],
            "commit": tag["commit"],
            "draft_id": draft["id"],
            "claim_asset": after["asset"],
        },
    }

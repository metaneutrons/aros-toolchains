#!/usr/bin/env python3
"""Read-only authentication seam for one claimed compiler/SDK candidate.

This composes the original protected-start verifier, original-dispatcher claim
signature verifier and sole-claim metadata observer. It authenticates only the
selected candidate and its captured bytes. It does not authenticate the actual
native workflow_dispatch event or its OIDC identity, provide durable exclusive
consumption, authorize dispatch, or qualify a release. No workflow invokes it.

Start and claim JSON are required to be exact canonical metadata. Their
signature bundles remain opaque, bounded byte strings selected by independent
SHA-256 pins and checked by the existing Sigstore verifier.
"""

from __future__ import annotations

import hashlib
import importlib.util
import os
from pathlib import Path


HERE = Path(__file__).resolve().parent
SCHEMA = "aros-toolchains-native-candidate-authentication-v2"
ASSURANCE = "authenticated-candidate-only-not-native-dispatch-or-qualification"
LIMITATIONS = [
    "does not authenticate the actual native workflow_dispatch event or OIDC identity",
    "does not provide durable exclusive claim consumption",
    "does not authorize dispatch or qualify a release",
]


_SPEC = importlib.util.spec_from_file_location(
    "native_claimed_candidate_observer",
    HERE / "observe-compiler-sdk-claimed-candidate-v2.py",
)
if _SPEC is None or _SPEC.loader is None:
    raise RuntimeError("native candidate observation dependency is unavailable")
OBSERVER = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(OBSERVER)
CLAIM = OBSERVER.CLAIM
START = OBSERVER.START


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _read_selected_inputs(
    *, record_path: Path, start_bundle_path: Path, claim_path: Path,
    claim_bundle_path: Path, expected_record_sha256: str,
    expected_start_bundle_sha256: str, expected_claim_sha256: str,
    expected_claim_bundle_sha256: str,
) -> tuple[bytes, bytes, bytes, bytes, dict[str, str]]:
    paths = (record_path, start_bundle_path, claim_path, claim_bundle_path)
    absolute = [path.absolute() for path in paths]
    START.require(len(set(absolute)) == len(absolute),
                  "start, claim and signature inputs must be separate paths")

    selected_digests = {
        "record": START.digest(expected_record_sha256, "selected start record"),
        "start_bundle": START.digest(expected_start_bundle_sha256, "selected start bundle"),
        "claim": START.digest(expected_claim_sha256, "selected dispatcher claim"),
        "claim_bundle": START.digest(expected_claim_bundle_sha256, "selected dispatcher signature"),
    }
    raw = START.ADMISSION.read_regular_file(record_path, "selected start record", START.MAX_RECORD)
    start_bundle = START.ADMISSION.read_regular_file(
        start_bundle_path, "selected start signature bundle", START.MAX_BUNDLE)
    claim_raw = START.ADMISSION.read_regular_file(claim_path, "selected dispatcher claim", START.MAX_RECORD)
    claim_bundle = START.ADMISSION.read_regular_file(
        claim_bundle_path, "selected dispatcher signature", START.MAX_BUNDLE)
    selected = {"record": raw, "start_bundle": start_bundle,
                "claim": claim_raw, "claim_bundle": claim_bundle}
    START.require(all(_sha(selected[name]) == digest for name, digest in selected_digests.items()),
                  "captured start, claim or signature bytes differ from independent SHA-256 pins")

    parsed_start = START.ADMISSION.parse_json(raw, "selected start record", maximum=START.MAX_RECORD)
    canonical_start = (START.ADMISSION.canonical_json(parsed_start) + "\n").encode("ascii")
    START.require(raw == canonical_start, "selected start record is not canonical JSON")
    START.require(claim_path.name == CLAIM.CLAIM_NAME,
                  "selected claim subject name differs from the fixed claim name")
    return raw, start_bundle, claim_raw, claim_bundle, selected_digests


def authenticate_candidate(
    record_path: Path,
    start_bundle_path: Path,
    claim_path: Path,
    claim_bundle_path: Path,
    source_context: dict,
    dispatcher_context: dict,
    dispatcher_job: dict,
    *,
    expected_record_sha256: str,
    expected_start_bundle_sha256: str,
    expected_claim_sha256: str,
    expected_claim_bundle_sha256: str,
    expected_claim_asset_id: int,
    runtime_lock: Path,
    runtime_directory: Path,
    runtime_interface: Path,
    runtime_host: str,
) -> dict:
    """Authenticate selected start/dispatcher signatures and sole claim bytes.

    Contexts, job identity, numeric asset ID, byte pins and runtime selectors
    are independent caller selections. The function is read-only and returns
    an authenticated-candidate-only observation, never native dispatch
    authority or release qualification.
    """
    START.require(os.environ.get("GH_HOST") == "github.com"
                  and bool(os.environ.get("GH_TOKEN")),
                  "native candidate authentication requires the fixed-host job token")
    START.positive(expected_claim_asset_id, "independently selected claim asset ID")
    selected_paths = (
        record_path, start_bundle_path, claim_path, claim_bundle_path,
        runtime_lock, runtime_directory / ".aros-tools-runtime-receipt-v1.json",
        runtime_interface,
    )
    START.require(len({path.absolute() for path in selected_paths}) == len(selected_paths),
                  "captured metadata, signatures and runtime evidence must use separate paths")

    record_raw, start_bundle, claim_raw, claim_bundle, selected_digests = _read_selected_inputs(
        record_path=record_path, start_bundle_path=start_bundle_path,
        claim_path=claim_path, claim_bundle_path=claim_bundle_path,
        expected_record_sha256=expected_record_sha256,
        expected_start_bundle_sha256=expected_start_bundle_sha256,
        expected_claim_sha256=expected_claim_sha256,
        expected_claim_bundle_sha256=expected_claim_bundle_sha256,
    )
    selected_start = START.ADMISSION.parse_json(
        record_raw, "selected start record", maximum=START.MAX_RECORD)
    selected_claim = CLAIM.validate_claim(
        claim_raw, record_raw, start_bundle,
        source_context=source_context,
        dispatcher_context=dispatcher_context,
        dispatcher_job=dispatcher_job,
        dispatcher_event="workflow_run",
        trigger_context=source_context,
    )

    # This executes the real dispatcher-owner/signature verifier. The result
    # is joined again below to the actual start signature/provider/runtime gate.
    verified_claim = CLAIM.verify_dispatcher_claim_signature(
        claim_path, claim_bundle_path,
        record_bytes=record_raw, start_bundle_bytes=start_bundle,
        source_context=source_context,
        dispatcher_context=dispatcher_context,
        dispatcher_job=dispatcher_job,
        expected_claim_sha256=selected_digests["claim"],
        expected_signature_sha256=selected_digests["claim_bundle"],
    )
    START.require(verified_claim == selected_claim,
                  "dispatcher signature verification selected another claim")

    observations: list[dict] = []

    def observe_bound_claim(record: dict) -> dict:
        START.require(record == selected_start,
                      "start verifier selected another captured record")
        checked_claim = CLAIM.validate_claim(
            claim_raw, record_raw, start_bundle,
            source_context=source_context,
            dispatcher_context=dispatcher_context,
            dispatcher_job=dispatcher_job,
            dispatcher_event="workflow_run",
            trigger_context=source_context,
        )
        START.require(checked_claim == selected_claim,
                      "sole-claim observation is not joined to authenticated inputs")
        observation = OBSERVER.observe_claimed_candidate_metadata_only(
            claim_raw, record_raw, start_bundle,
            source_context=source_context,
            dispatcher_context=dispatcher_context,
            dispatcher_job=dispatcher_job,
            dispatcher_event="workflow_run",
            trigger_context=source_context,
            expected_asset_id=expected_claim_asset_id,
        )
        observations.append(observation)
        return observation

    authenticated_start = START._verify_start_with_candidate_observer(
        record_path, start_bundle_path, source_context,
        runtime_lock=runtime_lock,
        runtime_directory=runtime_directory,
        runtime_interface=runtime_interface,
        runtime_host=runtime_host,
        candidate_observer=observe_bound_claim,
        expected_record_sha256=selected_digests["record"],
        expected_bundle_sha256=selected_digests["start_bundle"],
    )
    START.require(authenticated_start == selected_start,
                  "start authentication selected another captured record")
    START.require(len(observations) == 2 and observations[0] == observations[1],
                  "candidate closure was not observed identically before and after start rechecks")

    # Start/runtime verification may outlast the earlier dispatcher snapshot.
    # Reject a rerun or changed owner before handing back even this read-only
    # authenticated-candidate result; unchanged local bytes are not that proof.
    final_claim = CLAIM.verify_dispatcher_claim_signature(
        claim_path, claim_bundle_path,
        record_bytes=record_raw, start_bundle_bytes=start_bundle,
        source_context=source_context,
        dispatcher_context=dispatcher_context,
        dispatcher_job=dispatcher_job,
        expected_claim_sha256=selected_digests["claim"],
        expected_signature_sha256=selected_digests["claim_bundle"],
    )
    START.require(final_claim == verified_claim,
                  "dispatcher claim changed after start authentication")

    # Close all four exact caller paths after both provider/signature gates.
    final = (
        START.ADMISSION.read_regular_file(record_path, "selected start record", START.MAX_RECORD),
        START.ADMISSION.read_regular_file(
            start_bundle_path, "selected start signature bundle", START.MAX_BUNDLE),
        START.ADMISSION.read_regular_file(claim_path, "selected dispatcher claim", START.MAX_RECORD),
        START.ADMISSION.read_regular_file(
            claim_bundle_path, "selected dispatcher signature", START.MAX_BUNDLE),
    )
    expected = (record_raw, start_bundle, claim_raw, claim_bundle)
    expected_hashes = (
        selected_digests["record"], selected_digests["start_bundle"],
        selected_digests["claim"], selected_digests["claim_bundle"],
    )
    START.require(final == expected
                  and tuple(_sha(value) for value in final) == expected_hashes,
                  "captured start, claim or signature input changed during authentication")

    metadata = observations[-1]["metadata_observation"]
    return {
        "schema": SCHEMA,
        "assurance": ASSURANCE,
        "authenticated_candidate_only": {
            "tag_name": metadata["tag_name"],
            "commit": metadata["commit"],
            "draft_id": metadata["draft_id"],
            "claim_asset": metadata["claim_asset"],
        },
        "limitations": list(LIMITATIONS),
    }

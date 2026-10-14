#!/usr/bin/env python3
"""Offline composition tests for authenticated-candidate-only gating.

The start verifier, dispatcher claim signature verifier, claim codec, and
sole-claim observer execute normally. Provider metadata, the bounded numeric
asset GET, Git input reads and Sigstore CLI outputs are low-level fixtures;
these tests establish no live provider or native-event qualification.
"""

from __future__ import annotations

from contextlib import ExitStack
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[3]


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


start_tests = load(
    "native_candidate_start_test_fixtures_v2",
    ROOT / "scripts/toolchain/tests/test-compiler-sdk-release-start-v2.py",
)
native = load(
    "authenticate_compiler_sdk_native_candidate_v2",
    ROOT / "scripts/toolchain/authenticate-compiler-sdk-native-candidate-v2.py",
)
START = native.START
CLAIM = native.CLAIM
OBSERVER = native.OBSERVER
UPLOAD = OBSERVER.UPLOAD


def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


class NativeCandidateFixture:
    def __init__(self, root: Path):
        self.root = root.resolve()
        self.runtime = start_tests.RuntimeEvidenceFixture(self.root)
        self.record = copy.deepcopy(self.runtime.record)
        self.source_context = copy.deepcopy(self.record["context"])
        self.dispatcher_context = {
            "repository": self.source_context["repository"],
            "repository_id": self.source_context["repository_id"],
            "producer_commit": "9" * 40,
            "source_ref": START.ADMISSION.MAIN_REF,
            "workflow": CLAIM.WORKFLOW,
            "run_id": self.source_context["run_id"] + 1,
            "run_attempt": 1,
        }
        self.dispatcher_job = {
            "id": self.record["job"]["id"] + 1,
            "check_run_id": self.record["job"]["check_run_id"] + 1,
            "name": CLAIM.JOB,
        }
        self.dispatcher_event = "workflow_run"
        self.trigger_context = copy.deepcopy(self.source_context)
        self.record_raw = (START.ADMISSION.canonical_json(self.record) + "\n").encode("ascii")
        self.start_bundle = b"synthetic original start Sigstore bundle\n"
        self.claim_raw = CLAIM.claim_bytes(
            self.record_raw, self.start_bundle,
            source_context=self.source_context,
            dispatcher_context=self.dispatcher_context,
            dispatcher_job=self.dispatcher_job,
            dispatcher_event=self.dispatcher_event,
            trigger_context=self.trigger_context,
        )
        self.claim_bundle = b"synthetic dispatcher claim Sigstore bundle\n"
        self.asset_id = 887766
        self.asset_reads = 0
        self.signature_purposes: list[str] = []
        self.api_calls: list[str] = []
        self.origin_calls: list[list[str]] = []
        self.transport_calls: list[list[str]] = []
        self.git_calls: list[tuple[str, ...]] = []
        self.mutate_claim_after_second_asset_read = False
        self.mutate_start_after_second_asset_read = False
        self.probe: str | None = None

        self.record_path = self.root / "start.json"
        self.start_bundle_path = self.root / "start.sigstore.json"
        self.claim_path = self.root / CLAIM.CLAIM_NAME
        self.claim_bundle_path = self.root / "claim.sigstore.json"
        self.record_path.write_bytes(self.record_raw)
        self.start_bundle_path.write_bytes(self.start_bundle)
        self.claim_path.write_bytes(self.claim_raw)
        self.claim_bundle_path.write_bytes(self.claim_bundle)

        self.blobs = start_tests.input_bytes()
        self.blobs[start_tests.LOCK_PATH] = self.runtime.lock_path.read_bytes()
        self.provider = start_tests.provider_responses(self.record)
        self.repository = START.ADMISSION.REPOSITORY
        self.tag = self.record["tag"]
        self.draft = self.record["draft"]
        self.provider[f"repos/{self.repository}/releases/{self.draft['id']}"] = self.release()
        self.provider[
            f"repos/{self.repository}/releases/tags/{self.tag['name']}"] = self.release()

        self.dispatcher_run = start_tests.provider_run(self.dispatcher_context)
        self.dispatcher_job_provider = start_tests.provider_job(
            self.dispatcher_context, job_id=self.dispatcher_job["id"],
            check_id=self.dispatcher_job["check_run_id"], name=CLAIM.JOB,
        )
        self.stack = ExitStack()
        self.stack.enter_context(mock.patch.dict(os.environ, {
            "GH_HOST": "github.com",
            "GH_TOKEN": "synthetic-job-token",
        }, clear=True))
        self.stack.enter_context(mock.patch.object(START.ADMISSION, "api", side_effect=self.api))
        self.stack.enter_context(mock.patch.object(START.ADMISSION, "git", side_effect=self.git))
        self.stack.enter_context(mock.patch.object(START.ORIGIN, "gh_json", side_effect=self.origin))
        self.stack.enter_context(mock.patch.object(START, "bounded_gh", side_effect=self.signature))
        self.stack.enter_context(mock.patch.object(
            START.ADMISSION, "_bounded_subprocess", side_effect=self.bounded_subprocess,
        ))

    def close(self) -> None:
        self.stack.close()

    def asset(self, **overrides) -> dict:
        value = {
            "id": self.asset_id,
            "name": CLAIM.CLAIM_NAME,
            "state": "uploaded",
            "content_type": "application/json",
            "size": len(self.claim_raw),
            "digest": f"sha256:{sha256(self.claim_raw)}",
            "url": (f"https://api.github.com/repos/{self.repository}/releases/assets/"
                    f"{self.asset_id}"),
        }
        value.update(overrides)
        return value

    def release(self) -> dict:
        asset = self.asset()
        if self.probe == "wrong_asset_id":
            asset["id"] += 1
        elif self.probe == "wrong_asset_size":
            asset["size"] += 1
        elif self.probe == "wrong_asset_digest":
            asset["digest"] = "sha256:" + "0" * 64
        assets = [asset]
        if self.probe == "extra_asset":
            assets.append({"id": self.asset_id + 1, "name": "unexpected.json"})
        return {
            "id": self.draft["id"],
            "tag_name": self.tag["name"],
            "target_commitish": self.tag["commit"],
            "draft": True,
            "prerelease": False,
            "immutable": False,
            "assets": assets,
        }

    def api(self, path: str, **kwargs):
        self.api_calls.append(path)
        if kwargs:
            raise AssertionError(f"unexpected REST API options: {kwargs!r}")
        if path == f"repos/{self.repository}/actions/runs/{self.dispatcher_context['run_id']}/attempts/1":
            return copy.deepcopy(self.dispatcher_run)
        if path == f"repos/{self.repository}/actions/runs/{self.dispatcher_context['run_id']}":
            result = copy.deepcopy(self.dispatcher_run)
            if self.probe == "dispatcher_rerun":
                result["run_attempt"] = 2
            return result
        if path == f"repos/{self.repository}/actions/runs/{self.source_context['run_id']}":
            result = copy.deepcopy(self.provider[path])
            if self.probe == "source_rerun":
                result["run_attempt"] = 2
            return result
        if path in {
                f"repos/{self.repository}/releases/{self.draft['id']}",
                f"repos/{self.repository}/releases/tags/{self.tag['name']}",
        }:
            return self.release()
        if path in self.provider:
            value = copy.deepcopy(self.provider[path])
            if (self.probe == "public_empty_only" and "/releases/" in path
                    and "/tags/" not in path and isinstance(value, dict) and "assets" in value):
                value["assets"] = []
            if self.probe == "tag_ref_changed_after_first_claim_observation" and self.asset_reads >= 1:
                suffix = f"/git/ref/tags/{self.tag['name']}"
                if path.endswith(suffix):
                    value["object"]["sha"] = "f" * 40
            return value
        raise AssertionError(f"unexpected provider endpoint: {path!r}")

    def origin(self, arguments: list[str], purpose: str = "GitHub observation"):
        selected = list(arguments)
        self.origin_calls.append(selected)
        if selected[:1] != ["api"]:
            raise AssertionError(f"unexpected provider command: {selected!r}")
        if "--paginate" in selected:
            endpoint = selected[-1]
            if f"/runs/{self.source_context['run_id']}/" in endpoint:
                job = start_tests.provider_job(self.source_context)
            elif f"/runs/{self.dispatcher_context['run_id']}/" in endpoint:
                job = copy.deepcopy(self.dispatcher_job_provider)
            else:
                raise AssertionError(f"unexpected jobs endpoint: {endpoint!r}")
            return [{"total_count": 1, "jobs": [job]}]
        if len(selected) == 2:
            path = selected[1]
            if f"/runs/{self.source_context['run_id']}/" in path:
                return start_tests.provider_run(self.source_context)
            if f"/runs/{self.dispatcher_context['run_id']}/" in path:
                return copy.deepcopy(self.dispatcher_run)
        raise AssertionError(f"unexpected origin selector: {selected!r} ({purpose})")

    def git(self, *arguments: str) -> bytes:
        self.git_calls.append(arguments)
        if len(arguments) != 2 or arguments[0] != "show":
            raise AssertionError(f"unexpected local Git selector: {arguments!r}")
        selected = arguments[1]
        prefix = f"{self.record['context']['producer_commit']}:"
        if not selected.startswith(prefix):
            raise AssertionError("frozen input uses another producer commit")
        path = selected[len(prefix):]
        if path not in self.blobs:
            raise AssertionError(f"unexpected frozen input path: {path}")
        return self.blobs[path]

    def signature(self, arguments: list[str], purpose: str = "start provider observation"):
        selected = list(arguments)
        self.signature_purposes.append(purpose)
        if selected[:2] != ["attestation", "verify"]:
            raise AssertionError(f"unexpected signature command: {selected!r}")
        if purpose == "start signature authentication":
            subject = Path(selected[2])
            bundle = Path(selected[4])
            if subject.name != self.record_path.name or subject.read_bytes() != self.record_raw:
                raise AssertionError("start verifier did not receive the selected private record")
            if bundle.read_bytes() != self.start_bundle:
                raise AssertionError("start verifier did not receive the selected private bundle")
            if subject.stat().st_mode & 0o777 != 0o600 or bundle.stat().st_mode & 0o777 != 0o600:
                raise AssertionError("start verifier private copies were not mode 0600")
            return start_tests.attestation(
                self.record_raw, subject_name=self.record_path.name,
            )
        if purpose == "dispatcher claim signature authentication":
            subject = Path(selected[2])
            bundle = Path(selected[4])
            if subject.name != CLAIM.CLAIM_NAME or subject.read_bytes() != self.claim_raw:
                raise AssertionError("claim verifier did not receive the selected private claim")
            if bundle.read_bytes() != self.claim_bundle:
                raise AssertionError("claim verifier did not receive the selected private bundle")
            invocation = (f"https://github.com/{self.repository}/actions/runs/"
                          f"{self.dispatcher_context['run_id']}/attempts/1")
            return start_tests.attestation(
                self.claim_raw, invocation=invocation, subject_name=CLAIM.CLAIM_NAME,
            )
        raise AssertionError(f"unexpected signature purpose: {purpose}")

    def bounded_subprocess(self, command: list[str], **kwargs):
        selected = list(command)
        self.transport_calls.append(selected)
        if selected[:2] != ["gh", "api"] or selected[0] != "gh":
            raise AssertionError("numeric claim readback attempted a non-GitHub command")
        if "--method" not in selected or selected[selected.index("--method") + 1] != "GET":
            raise AssertionError("native candidate observer attempted a provider mutation")
        if "--hostname" not in selected or selected[selected.index("--hostname") + 1] != "github.com":
            raise AssertionError("claim byte readback did not pin GitHub.com")
        if "X-GitHub-Api-Version: 2022-11-28" not in selected:
            raise AssertionError("claim byte readback omitted the pinned API version")
        if "Accept: application/octet-stream" not in selected:
            raise AssertionError("unexpected low-level GitHub API transport")
        environment = kwargs["env"]
        if environment.get("GH_HOST") != "github.com" or environment.get("GH_TOKEN") != "synthetic-job-token":
            raise AssertionError("claim byte readback did not use the fixed-host job token")
        if any(key in environment for key in (
                "GITHUB_TOKEN", "GH_AUTH_TOKEN", "GH_ENTERPRISE_TOKEN",
                "GITHUB_ENTERPRISE_TOKEN", "GOVERNANCE_TOKEN",
                "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_URL")):
            raise AssertionError("claim byte readback leaked an alternate credential or OIDC token")
        self.asset_reads += 1
        if self.probe == "altered_claim_bytes":
            raw = self.claim_raw + b"different"
        else:
            raw = self.claim_raw
        if self.asset_reads == 2:
            if self.mutate_claim_after_second_asset_read:
                self.claim_path.write_bytes(self.claim_raw + b"changed after metadata observation\n")
            if self.mutate_start_after_second_asset_read:
                self.record_path.write_bytes(self.record_raw + b"changed after metadata observation\n")
        output = (b"HTTP/2 200 Fixture\r\ncontent-type: application/json\r\n\r\n" + raw)
        return subprocess.CompletedProcess(selected, 0, output, b"")

    def pins(self) -> dict[str, str]:
        return {
            "expected_record_sha256": sha256(self.record_raw),
            "expected_start_bundle_sha256": sha256(self.start_bundle),
            "expected_claim_sha256": sha256(self.claim_raw),
            "expected_claim_bundle_sha256": sha256(self.claim_bundle),
        }

    def call(self, **overrides) -> dict:
        arguments = {
            "record_path": self.record_path,
            "start_bundle_path": self.start_bundle_path,
            "claim_path": self.claim_path,
            "claim_bundle_path": self.claim_bundle_path,
            "source_context": self.source_context,
            "dispatcher_context": self.dispatcher_context,
            "dispatcher_job": self.dispatcher_job,
            **self.pins(),
            "expected_claim_asset_id": self.asset_id,
            "runtime_lock": self.runtime.lock_path,
            "runtime_directory": self.runtime.directory,
            "runtime_interface": self.runtime.interface_path,
            "runtime_host": self.runtime.host,
        }
        arguments.update(overrides)
        return native.authenticate_candidate(**arguments)

    def assert_read_only(self, testcase: unittest.TestCase) -> None:
        testcase.assertEqual(self.signature_purposes.count("start signature authentication"), 1)
        testcase.assertEqual(self.signature_purposes.count("dispatcher claim signature authentication"), 2)
        testcase.assertTrue(self.transport_calls)
        testcase.assertTrue(all(command[command.index("--method") + 1] == "GET"
                                for command in self.transport_calls))
        testcase.assertFalse(any("POST" in command or "PATCH" in command or "DELETE" in command
                                 for command in self.transport_calls))
        testcase.assertEqual(self.asset_reads, len(self.transport_calls))


class NativeCandidateAuthenticationTests(unittest.TestCase):
    def fixture(self) -> NativeCandidateFixture:
        temporary = tempfile.TemporaryDirectory(
            prefix=".native-candidate-auth-test.", dir=ROOT,
        )
        self.addCleanup(temporary.cleanup)
        fixture = NativeCandidateFixture(Path(temporary.name))
        self.addCleanup(fixture.close)
        return fixture

    def assert_rejected(self, fixture: NativeCandidateFixture, error=START.StartError,
                        message: str | None = None, **overrides) -> None:
        with self.assertRaises(error) as raised:
            fixture.call(**overrides)
        if message is not None:
            self.assertRegex(str(raised.exception), message)

    def test_exact_start_dispatcher_signature_and_claim_candidate_composition_passes(self) -> None:
        fixture = self.fixture()
        result = fixture.call()
        self.assertEqual(result, {
            "schema": native.SCHEMA,
            "assurance": native.ASSURANCE,
            "authenticated_candidate_only": {
                "tag_name": fixture.tag["name"],
                "commit": fixture.tag["commit"],
                "draft_id": fixture.draft["id"],
                "claim_asset": {
                    "id": fixture.asset_id,
                    "name": CLAIM.CLAIM_NAME,
                    "size": len(fixture.claim_raw),
                    "sha256": sha256(fixture.claim_raw),
                },
            },
            "limitations": native.LIMITATIONS,
        })
        fixture.assert_read_only(self)
        self.assertEqual(len(fixture.git_calls), len(fixture.record["admission"]["inputs"]))
        self.assertTrue(any("/releases/assets/887766" in " ".join(call)
                            for call in fixture.transport_calls))
        self.assertEqual(len([path for path in fixture.api_calls if "/releases/" in path]), 8)

    def test_public_start_verifier_keeps_its_exact_signature_and_strict_empty_draft(self) -> None:
        fixture = self.fixture()
        names = list(__import__("inspect").signature(START.verify_start).parameters)
        self.assertEqual(names, [
            "record_path", "bundle_path", "source_context", "runtime_lock",
            "runtime_directory", "runtime_interface", "runtime_host",
            "expected_record_sha256", "expected_bundle_sha256",
        ])
        with self.assertRaisesRegex(START.StartError, "empty stable candidate"):
            START.verify_start(
                fixture.record_path, fixture.start_bundle_path, fixture.source_context,
                runtime_lock=fixture.runtime.lock_path,
                runtime_directory=fixture.runtime.directory,
                runtime_interface=fixture.runtime.interface_path,
                runtime_host=fixture.runtime.host,
                expected_record_sha256=sha256(fixture.record_raw),
                expected_bundle_sha256=sha256(fixture.start_bundle),
            )
        self.assertNotIn("dispatcher claim signature authentication", fixture.signature_purposes)

    def test_source_dispatcher_and_job_mismatches_fail_before_provider_reads(self) -> None:
        for label, field, value in (
            ("source", "source_context", {"repository": "attacker/other"}),
            ("dispatcher", "dispatcher_context", {"run_id": 1}),
            ("job", "dispatcher_job", {"id": 991122}),
        ):
            with self.subTest(selection=label):
                fixture = self.fixture()
                selected = copy.deepcopy(getattr(fixture, field))
                selected.update(value)
                self.assert_rejected(fixture, **{field: selected})
                self.assertEqual(fixture.api_calls, [])
                self.assertEqual(fixture.origin_calls, [])
                self.assertEqual(fixture.signature_purposes, [])

    def test_dispatcher_signature_must_bind_its_original_run_and_exact_claim_subject(self) -> None:
        fixture = self.fixture()
        real_signature = fixture.signature

        def wrong_invocation(arguments, purpose="start provider observation"):
            result = real_signature(arguments, purpose)
            if purpose == "dispatcher claim signature authentication":
                result[0]["verificationResult"]["signature"]["certificate"]["runInvocationURI"] += "/rerun"
            return result

        with mock.patch.object(START, "bounded_gh", side_effect=wrong_invocation):
            self.assert_rejected(fixture, message="another original attempt")
        self.assertEqual(fixture.signature_purposes.count("dispatcher claim signature authentication"), 1)
        self.assertNotIn("start signature authentication", fixture.signature_purposes)

    def test_start_signature_subject_and_provider_reruns_are_rejected(self) -> None:
        fixture = self.fixture()
        real_signature = fixture.signature

        def wrong_start_subject(arguments, purpose="start provider observation"):
            result = real_signature(arguments, purpose)
            if purpose == "start signature authentication":
                result[0]["verificationResult"]["statement"]["subject"][0]["name"] = "other.json"
            return result

        with mock.patch.object(START, "bounded_gh", side_effect=wrong_start_subject):
            self.assert_rejected(fixture, message="start signature subject differs")

        for case in ("source_rerun", "dispatcher_rerun"):
            with self.subTest(rerun=case):
                fixture = self.fixture()
                fixture.probe = case
                self.assert_rejected(fixture, message="rerun")

    def test_dispatcher_rerun_during_start_authentication_is_rejected_before_handoff(self) -> None:
        fixture = self.fixture()
        signature = fixture.signature

        def rerun_after_first_dispatcher_check(arguments, purpose="start provider observation"):
            result = signature(arguments, purpose)
            if purpose == "start signature authentication":
                fixture.probe = "dispatcher_rerun"
            return result

        with mock.patch.object(START, "bounded_gh", side_effect=rerun_after_first_dispatcher_check):
            self.assert_rejected(fixture, message="rerun")
        self.assertEqual(fixture.asset_reads, 2)
        self.assertEqual(fixture.signature_purposes, [
            "dispatcher claim signature authentication", "start signature authentication",
        ])

    def test_explicit_pins_asset_identity_and_numeric_raw_bytes_are_required(self) -> None:
        for field in ("expected_record_sha256", "expected_start_bundle_sha256",
                      "expected_claim_sha256", "expected_claim_bundle_sha256"):
            with self.subTest(pin=field):
                fixture = self.fixture()
                self.assert_rejected(fixture, message="differ from independent SHA-256 pins",
                                     **{field: "0" * 64})
                self.assertEqual(fixture.api_calls, [])
                self.assertEqual(fixture.signature_purposes, [])

        fixture = self.fixture()
        self.assert_rejected(fixture, message="asset ID differs",
                             expected_claim_asset_id=fixture.asset_id + 1)

        fixture = self.fixture()
        fixture.probe = "altered_claim_bytes"
        self.assert_rejected(fixture, message="numeric byte readback differs")

        for case in ("wrong_asset_id", "wrong_asset_size", "wrong_asset_digest", "extra_asset"):
            with self.subTest(asset=case):
                fixture = self.fixture()
                fixture.probe = case
                self.assert_rejected(fixture)

    def test_input_paths_must_be_distinct_bounded_unlinked_regular_files(self) -> None:
        fixture = self.fixture()
        with self.assertRaisesRegex(START.StartError, "separate paths"):
            fixture.call(claim_bundle_path=fixture.start_bundle_path)
        self.assertEqual(fixture.api_calls, [])

        fixture = self.fixture()
        with self.assertRaisesRegex(START.StartError, "runtime evidence must use separate paths"):
            fixture.call(runtime_lock=fixture.record_path)
        self.assertEqual(fixture.api_calls, [])

        fixture = self.fixture()
        target = fixture.root / "claim-copy.json"
        target.write_bytes(fixture.claim_raw)
        fixture.claim_path.unlink()
        fixture.claim_path.symlink_to(target)
        with self.assertRaises((START.ADMISSION.AdmissionError, OSError)):
            fixture.call()
        self.assertEqual(fixture.api_calls, [])

        fixture = self.fixture()
        hardlink = fixture.root / "claim-hardlink.json"
        os.link(fixture.claim_path, hardlink)
        with self.assertRaisesRegex(START.ADMISSION.AdmissionError, "singly-linked regular file"):
            fixture.call()
        self.assertEqual(fixture.api_calls, [])

    def test_fixed_github_host_job_token_and_opaque_bundle_pins_are_required(self) -> None:
        fixture = self.fixture()
        with mock.patch.dict(os.environ, {"GH_HOST": "api.github.com", "GH_TOKEN": "token"}, clear=True):
            with self.assertRaisesRegex(START.StartError, "fixed-host job token"):
                fixture.call()
        self.assertEqual(fixture.api_calls, [])

        fixture = self.fixture()
        with mock.patch.dict(os.environ, {"GH_HOST": "github.com"}, clear=True):
            with self.assertRaisesRegex(START.StartError, "fixed-host job token"):
                fixture.call()
        self.assertEqual(fixture.api_calls, [])

    def test_late_input_changes_and_candidate_drift_reject_after_readback(self) -> None:
        for label, selector in (
            ("claim", {"mutate_claim_after_second_asset_read": True}),
            ("start", {"mutate_start_after_second_asset_read": True}),
        ):
            with self.subTest(input=label):
                fixture = self.fixture()
                fixture.mutate_claim_after_second_asset_read = selector.get(
                    "mutate_claim_after_second_asset_read", False)
                fixture.mutate_start_after_second_asset_read = selector.get(
                    "mutate_start_after_second_asset_read", False)
                self.assert_rejected(
                    fixture,
                    message="changed during authentication|differs from selected bytes",
                )
                self.assertEqual(fixture.asset_reads, 2)

        fixture = self.fixture()
        fixture.probe = "tag_ref_changed_after_first_claim_observation"
        self.assert_rejected(fixture, message="remote ref differs")
        self.assertEqual(fixture.asset_reads, 1)

    def test_failed_provider_qualification_never_becomes_a_candidate_result(self) -> None:
        fixture = self.fixture()
        fixture.probe = "source_rerun"
        self.assert_rejected(fixture, message="start run was rerun")
        self.assertEqual(fixture.asset_reads, 0)
        self.assertNotIn("start signature authentication", fixture.signature_purposes)


if __name__ == "__main__":
    unittest.main(verbosity=2)

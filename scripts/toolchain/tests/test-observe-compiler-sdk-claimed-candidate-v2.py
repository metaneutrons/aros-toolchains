#!/usr/bin/env python3
"""Offline tests for the read-only claimed-candidate metadata observer.

The actual claim codec, observer, start tag reader, release metadata reader,
and claim asset validator run. Only the bounded GitHub subprocess is replaced
by finite HTTP fixtures. These tests establish neither source/dispatcher
signature authenticity nor native exclusive consumption or qualification.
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
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[3]


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


codec_tests = load(
    "claimed_candidate_codec_fixtures_v2",
    ROOT / "scripts/toolchain/tests/test-compiler-sdk-dispatch-claim-v2.py",
)
codec_tests.DispatchClaimCodecTests.setUpClass()
observer = load(
    "observe_compiler_sdk_claimed_candidate_v2",
    ROOT / "scripts/toolchain/observe-compiler-sdk-claimed-candidate-v2.py",
)
UPLOAD = observer.UPLOAD
CLAIM = observer.CLAIM
START = observer.START


class ObserverFixture:
    def __init__(self, *, probe: str | None = None):
        self.probe = probe
        self.source = codec_tests.DispatchClaimCodecTests
        self.record_bytes = self.source.record_bytes
        self.bundle_bytes = self.source.bundle_bytes
        self.claim_raw = self.source.raw
        self.source_context = copy.deepcopy(self.source.source_context)
        self.dispatcher_context = copy.deepcopy(self.source.dispatcher_context)
        self.dispatcher_job = copy.deepcopy(self.source.dispatcher_job)
        self.dispatcher_event = "workflow_run"
        self.trigger_context = copy.deepcopy(self.source.source_context)
        self.candidate = self.source.value["candidate"]
        self.repository = START.ADMISSION.REPOSITORY
        self.tag = self.candidate["tag"]
        self.draft = self.candidate["draft"]
        self.asset_id = 887766
        self.asset_reads = 0
        self.repository_reads = 0
        self.calls: list[dict] = []
        self.events: list[str] = []
        self.stack = ExitStack()
        child_env = {
            "GH_TOKEN": "synthetic-job-token",
            "GH_HOST": "attacker.invalid",
            "GITHUB_TOKEN": "synthetic-github-token",
            "GH_AUTH_TOKEN": "synthetic-gh-auth-token",
            "GH_ENTERPRISE_TOKEN": "synthetic-gh-enterprise-token",
            "GITHUB_ENTERPRISE_TOKEN": "synthetic-enterprise-token",
            "GOVERNANCE_TOKEN": "synthetic-governance-token",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "synthetic-oidc-token",
            "ACTIONS_ID_TOKEN_REQUEST_URL": "https://oidc.invalid/request",
        }
        self.stack.enter_context(mock.patch.dict(os.environ, child_env, clear=True))
        self.stack.enter_context(mock.patch.object(
            START.ADMISSION, "_bounded_subprocess", side_effect=self.bounded_process,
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
            "digest": f"sha256:{hashlib.sha256(self.claim_raw).hexdigest()}",
            "url": (f"https://api.github.com/repos/{self.repository}/releases/assets/"
                    f"{self.asset_id}"),
        }
        value.update(overrides)
        return value

    def release(self) -> dict:
        value = {
            "id": self.draft["id"],
            "tag_name": self.tag["name"],
            "target_commitish": self.tag["commit"],
            "draft": True,
            "prerelease": False,
            "immutable": False,
            "assets": [self.asset()],
        }
        if self.probe == "extra_asset":
            value["assets"].append({"id": 554433, "name": "other.json"})
        elif self.probe == "missing_asset":
            value["assets"] = []
        elif self.probe == "public_release":
            value["draft"] = False
        elif self.probe == "immutable_release":
            value["immutable"] = True
        elif self.probe == "different_draft_id":
            value["id"] += 1
        elif self.probe == "wrong_tag":
            value["tag_name"] = "v99.99.99"
        elif self.probe == "bad_asset_size":
            value["assets"][0]["size"] += 1
        elif self.probe == "bad_asset_digest":
            value["assets"][0]["digest"] = "sha256:" + "0" * 64
        elif self.probe == "bad_asset_id":
            value["assets"][0]["id"] += 1
        elif self.probe == "bad_asset_mime":
            value["assets"][0]["content_type"] = "application/octet-stream"
        elif self.probe == "bad_asset_state":
            value["assets"][0]["state"] = "new"
        return value

    def metadata(self, path: str) -> dict:
        self.events.append(path)
        if path == f"repos/{self.repository}":
            self.repository_reads += 1
            value = {
                "full_name": self.repository,
                "archived": False,
                "disabled": False,
                "default_branch": "main",
            }
            if self.probe == "archived_repository" or (
                    self.probe == "repository_archived_after_readback" and self.asset_reads):
                value["archived"] = True
            if self.probe == "wrong_repository":
                value["full_name"] = "attacker/other"
            return value
        if path == f"repos/{self.repository}/git/ref/tags/{self.tag['name']}":
            object_sha = self.tag["object"]
            if self.probe == "tag_changed_after_readback" and self.asset_reads:
                object_sha = "f" * 40
            return {
                "ref": f"refs/tags/{self.tag['name']}",
                "object": {
                    "type": "tag",
                    "sha": object_sha,
                    "url": (f"https://api.github.com/repos/{self.repository}/git/tags/"
                            f"{self.tag['object']}"),
                },
            }
        if path == f"repos/{self.repository}/git/tags/{self.tag['object']}":
            return {
                "sha": self.tag["object"],
                "tag": self.tag["name"],
                "object": {"type": "commit", "sha": self.tag["commit"]},
                "tagger": {"date": self.tag_time()},
            }
        if path in {
            f"repos/{self.repository}/releases/{self.draft['id']}",
            f"repos/{self.repository}/releases/tags/{self.tag['name']}",
        }:
            value = self.release()
            if self.probe == "different_by_tag_draft_id" and "/tags/" in path:
                value["id"] += 1
            if self.probe == "draft_changed_after_readback" and self.asset_reads:
                value["assets"] = []
            return value
        raise AssertionError(f"unexpected metadata endpoint: {path}")

    def tag_time(self) -> str:
        from datetime import datetime, timezone
        return datetime.fromtimestamp(self.tag["epoch"], timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def bounded_process(self, command: list[str], **kwargs):
        if command[:2] != ["gh", "api"]:
            raise AssertionError(f"unexpected provider executable: {command!r}")
        method = command[command.index("--method") + 1]
        if method != "GET":
            raise AssertionError("metadata observer attempted a provider mutation")
        environment = kwargs["env"]
        if environment.get("GH_HOST") != "github.com" or environment.get("GH_TOKEN") != "synthetic-job-token":
            raise AssertionError("observer did not use the fixed-host job token")
        if set(environment) != {"GH_HOST", "GH_TOKEN"}:
            raise AssertionError("provider child received an alternate credential or OIDC request token")
        if "--hostname" not in command or command[command.index("--hostname") + 1] != "github.com":
            raise AssertionError("provider request did not pin GitHub.com")
        if "X-GitHub-Api-Version: 2022-11-28" not in command:
            raise AssertionError("provider request omitted the pinned API version")
        path = command[2]
        self.calls.append({"command": list(command), "environment": dict(environment), "path": path})
        if "Accept: application/octet-stream" in command:
            self.asset_reads += 1
            self.events.append("numeric-bytes")
            data = self.claim_raw
            if self.probe == "altered_numeric_bytes":
                data += b"changed"
            return self.http(200, data)
        value = self.metadata(path)
        return self.http(200, json.dumps(value, separators=(",", ":")).encode("utf-8"))

    @staticmethod
    def http(status: int, body: bytes) -> subprocess.CompletedProcess:
        stdout = (f"HTTP/2 {status} Fixture\r\ncontent-type: application/json\r\n\r\n".encode("ascii")
                  + body)
        return subprocess.CompletedProcess(["gh", "api"], 0, stdout, b"")

    def call(self, *, raw: bytes | None = None, asset_id: int | None = None) -> dict:
        return observer.observe_claimed_candidate_metadata_only(
            self.claim_raw if raw is None else raw,
            self.record_bytes,
            self.bundle_bytes,
            source_context=self.source_context,
            dispatcher_context=self.dispatcher_context,
            dispatcher_job=self.dispatcher_job,
            dispatcher_event=self.dispatcher_event,
            trigger_context=self.trigger_context,
            expected_asset_id=self.asset_id if asset_id is None else asset_id,
        )

    def assert_read_only(self, testcase: unittest.TestCase) -> None:
        testcase.assertTrue(self.calls)
        testcase.assertTrue(all(call["command"][call["command"].index("--method") + 1] == "GET"
                                for call in self.calls))
        testcase.assertTrue(all("uploads.github.com" not in call["path"] for call in self.calls))
        testcase.assertEqual(sum("Accept: application/octet-stream" in call["command"]
                                 for call in self.calls), self.asset_reads)


class ClaimedCandidateObserverTests(unittest.TestCase):
    def fixture(self, **kwargs) -> ObserverFixture:
        value = ObserverFixture(**kwargs)
        self.addCleanup(value.close)
        return value

    def test_valid_closed_candidate_reads_numeric_bytes_and_rechecks_full_closure(self) -> None:
        fixture = self.fixture()
        result = fixture.call()
        expected_asset = {
            "id": fixture.asset_id,
            "name": CLAIM.CLAIM_NAME,
            "size": len(fixture.claim_raw),
            "sha256": hashlib.sha256(fixture.claim_raw).hexdigest(),
        }
        self.assertEqual(result, {
            "schema": observer.SCHEMA,
            "assurance": observer.ASSURANCE,
            "metadata_observation": {
                "tag_name": fixture.tag["name"],
                "commit": fixture.tag["commit"],
                "draft_id": fixture.draft["id"],
                "claim_asset": expected_asset,
            },
        })
        self.assertEqual(fixture.asset_reads, 1)
        self.assertEqual(fixture.events.count(f"repos/{fixture.repository}"), 2)
        self.assertEqual(fixture.events.count(
            f"repos/{fixture.repository}/git/ref/tags/{fixture.tag['name']}"), 2)
        self.assertEqual(fixture.events.count(
            f"repos/{fixture.repository}/git/tags/{fixture.tag['object']}"), 2)
        self.assertEqual(fixture.events.count(
            f"repos/{fixture.repository}/releases/{fixture.draft['id']}"), 2)
        self.assertEqual(fixture.events.count(
            f"repos/{fixture.repository}/releases/tags/{fixture.tag['name']}"), 2)
        self.assertLess(fixture.events.index("numeric-bytes"),
                        max(index for index, event in enumerate(fixture.events)
                            if event.startswith(f"repos/{fixture.repository}/releases/")))
        fixture.assert_read_only(self)
        self.assertNotIn("qualified", json.dumps(result).lower())
        self.assertNotIn("dispatch_authority", json.dumps(result).lower())

    def test_release_or_fixed_asset_closure_mismatches_are_rejected(self) -> None:
        probes = (
            "extra_asset", "missing_asset", "public_release", "immutable_release",
            "different_draft_id", "different_by_tag_draft_id", "wrong_tag",
            "bad_asset_size", "bad_asset_digest", "bad_asset_id", "bad_asset_mime",
            "bad_asset_state",
        )
        for probe in probes:
            with self.subTest(probe=probe):
                fixture = self.fixture(probe=probe)
                with self.assertRaises((START.StartError, START.ADMISSION.AdmissionError)):
                    fixture.call()
                fixture.assert_read_only(self)
                self.assertEqual(fixture.asset_reads, 0)

    def test_active_repository_identity_and_status_are_required(self) -> None:
        for probe in ("archived_repository", "wrong_repository"):
            with self.subTest(probe=probe):
                fixture = self.fixture(probe=probe)
                with self.assertRaises(START.ADMISSION.AdmissionError):
                    fixture.call()
                fixture.assert_read_only(self)
                self.assertEqual(fixture.events, [f"repos/{fixture.repository}"])

    def test_asset_id_must_be_independently_selected_canonical_positive_integer(self) -> None:
        for invalid_id in (0, -1, True, "887766"):
            with self.subTest(asset_id=invalid_id):
                fixture = self.fixture()
                with self.assertRaises(START.StartError):
                    fixture.call(asset_id=invalid_id)
                self.assertEqual(fixture.calls, [])

    def test_numeric_claim_bytes_must_match_then_draft_closure_is_reobserved(self) -> None:
        altered = self.fixture(probe="altered_numeric_bytes")
        with self.assertRaisesRegex(START.StartError, "numeric byte readback differs"):
            altered.call()
        altered.assert_read_only(self)
        self.assertEqual(altered.asset_reads, 1)
        # A changed draft/asset closure after exact byte readback is not handed
        # back as even a metadata observation.
        changed = self.fixture(probe="draft_changed_after_readback")
        with self.assertRaises(START.StartError):
            changed.call()
        changed.assert_read_only(self)
        self.assertEqual(changed.asset_reads, 1)

    def test_repository_or_tag_drift_after_numeric_readback_rejects_observation(self) -> None:
        for probe in ("repository_archived_after_readback", "tag_changed_after_readback"):
            with self.subTest(probe=probe):
                fixture = self.fixture(probe=probe)
                with self.assertRaises((START.StartError, START.ADMISSION.AdmissionError)):
                    fixture.call()
                fixture.assert_read_only(self)
                self.assertEqual(fixture.asset_reads, 1)

    def test_structural_claim_join_failure_stops_before_any_provider_observation(self) -> None:
        fixture = self.fixture()
        changed = copy.deepcopy(fixture.dispatcher_context)
        changed["run_id"] += 5
        fixture.dispatcher_context = changed
        with self.assertRaises((START.StartError, START.ADMISSION.AdmissionError)):
            fixture.call()
        self.assertEqual(fixture.calls, [])
        self.assertEqual(fixture.events, [])

        oversized = self.fixture()
        with self.assertRaises(START.StartError):
            oversized.call(raw=b"x" * (START.MAX_RECORD + 1))
        self.assertEqual(oversized.calls, [])
        self.assertEqual(oversized.events, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)

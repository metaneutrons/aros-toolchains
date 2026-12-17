#!/usr/bin/env python3
"""Pure preparation policy tests; native source verification remains separate."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location(
    "prepare_sdk_inputs", ROOT / "scripts/toolchain/prepare-compiler-sdk-inputs-v2.py"
)
MODULE = importlib.util.module_from_spec(spec)
spec.loader.exec_module(MODULE)


class PreparationPolicyTests(unittest.TestCase):
    def committed(self):
        return json.loads((ROOT / "toolchains/compiler-sdk-ci-selection-v2.json").read_bytes())

    def selection(self):
        # The committed selection may be compiler-only; probes need one SDK.
        selection = self.committed()
        if not selection["sdks"]:
            group = selection["groups"][0]
            profile = json.loads((ROOT / group["profiles"]).read_bytes())["profiles"][0]["name"]
            selection["sdks"] = [{
                "id": profile,
                "version": "0.1.0",
                "source_date_epoch": 1794085910,
                "source_preset": profile,
                "compiler_profiles": [{"group_id": group["id"], "profile": profile}],
            }]
        return selection

    def test_committed_selection_is_structurally_valid(self):
        selected = MODULE.validate_selection(self.committed())
        self.assertEqual([group["id"] for group in selected["groups"]], ["gnu", "gnu-arm"])
        self.assertEqual(selected["sdks"], [])

    def test_gnu_profile_source_closures_match_native_executor(self):
        executor = tomllib.loads((ROOT / "toolchains/producer-executor-v1.toml").read_text())
        groups = {item["id"]: item for item in executor["groups"]}
        expected = {"gnu": {"pc-x86_64", "rpi-aarch64", "rv32-esp32p4"},
                    "gnu-arm": {"arm-raspi"}}
        self.assertEqual(set(groups), set(expected))
        overlays = {}
        for selection in self.committed()["groups"]:
            name = selection["id"]
            group = groups[name]
            for field in ("source_lock", "profiles"):
                self.assertEqual(group[field], selection[field])
            profiles = json.loads((ROOT / group["profiles"]).read_bytes())["profiles"]
            self.assertCountEqual([row["name"] for row in profiles], expected[name])
            sources = json.loads((ROOT / group["source_lock"]).read_bytes())["sources"]
            needs_softfloat = name == "gnu-arm"
            self.assertEqual(any(row["component"] == "softfloat" for row in sources),
                             needs_softfloat)
            raw = (ROOT / group["source_overlay"]).read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(), group["source_overlay_sha256"])
            overlays[name] = json.loads(raw)["entries"]
            ids = ["host-cc-name"]
            if needs_softfloat:
                ids.append("softfloat-source-cache")
            self.assertEqual([entry["id"] for entry in overlays[name]], ids)
        self.assertEqual(overlays["gnu"], overlays["gnu-arm"][:-1])

    def test_fixture_selection_with_one_sdk_is_structurally_valid(self):
        selected = MODULE.validate_selection(self.selection())
        self.assertEqual(len(selected["sdks"]), 1)

    def test_duplicate_json_keys_and_nonfinite_numbers_are_rejected(self):
        for raw in (b'{"id":1,"id":2}', b'{"epoch":NaN}'):
            with self.assertRaises(MODULE.PreparationError):
                MODULE.parse_json(raw, "selection")

    def test_selection_rejects_schema_pins_unknown_fields_and_unsafe_paths(self):
        probes = []
        for key, value in (("schema", "legacy"), ("source_commit", "0" * 40),
                           ("tools_commit", "main"), ("unexpected", "ignored")):
            probe = self.selection()
            probe[key] = value
            probes.append(probe)
        for relative in ("/tmp/profiles.json", "toolchains/../profiles.json", "toolchains//profiles.json"):
            probe = self.selection()
            probe["groups"][0]["profiles"] = relative
            probes.append(probe)
        for probe in probes:
            with self.assertRaises(MODULE.PreparationError):
                MODULE.validate_selection(probe)

    def test_sdk_epoch_and_group_associations_are_explicit(self):
        for epoch in (True, -1, MODULE.MAX_SOURCE_DATE_EPOCH + 1):
            probe = self.selection()
            probe["sdks"][0]["source_date_epoch"] = epoch
            with self.assertRaises(MODULE.PreparationError):
                MODULE.validate_selection(probe)
        probe = self.selection()
        probe["sdks"][0]["compiler_profiles"][0]["group_id"] = "unselected"
        with self.assertRaises(MODULE.PreparationError):
            MODULE.validate_selection(probe)
        probe = self.selection()
        probe["sdks"].append(copy.deepcopy(probe["sdks"][0]))
        with self.assertRaises(MODULE.PreparationError):
            MODULE.validate_selection(probe)

    def test_existing_output_and_symbolic_links_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            existing = root / "existing"
            existing.mkdir()
            with self.assertRaises(MODULE.PreparationError):
                MODULE.absent_destination(str(existing), "output")
            linked = root / "linked"
            linked.symlink_to(existing, target_is_directory=True)
            with self.assertRaises(MODULE.PreparationError):
                MODULE.absolute_existing(str(linked), "source", "directory")
            self.assertEqual(MODULE.absent_destination(str(root / "fresh"), "output"), root / "fresh")

    def test_recipe_self_digest_is_not_the_raw_document_digest(self):
        path = Path("/selected/recipe.json")
        raw = json.dumps({"schema": "aros-toolchain-recipe-v2", "recipe_sha256": "a" * 64}).encode()
        stage = {"path": str(path), "sha256": "a" * 64}
        self.assertNotEqual(MODULE.digest(raw), stage["sha256"])
        MODULE.verify_recipe_stage(stage, path, raw)
        with self.assertRaises(MODULE.PreparationError):
            MODULE.verify_recipe_stage({"path": str(path), "sha256": MODULE.digest(raw)}, path, raw)
        with self.assertRaises(MODULE.PreparationError):
            MODULE.verify_recipe_stage({"path": "/other/recipe.json", "sha256": "a" * 64}, path, raw)


if __name__ == "__main__":
    unittest.main()

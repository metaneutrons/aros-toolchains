#!/usr/bin/env python3
"""Tests of the scripts behind toolchain-publish.yml."""

import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile

TOOLCHAIN = Path(__file__).resolve().parents[1]
ROOT = TOOLCHAIN.parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), TOOLCHAIN / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def record(data):
    return {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}


class PublishRelease(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_source_lock_names_every_compiler_source_once(self):
        fetch = load("fetch-upstream-sdk-sources")
        entries = fetch.load(ROOT, ROOT / "toolchains/upstream-sdk-sources.json")
        compiler = json.loads((ROOT / "toolchains/gnu-16.2.0.sources.json").read_text())
        self.assertEqual(len(entries), len(compiler["sources"]) + 3)
        self.assertIn(Path("codesets/6.22.tar.gz"), entries)
        self.assertIn(Path("UnicodeData.txt"), entries)

    def test_changed_source_is_not_accepted(self):
        fetch = load("fetch-upstream-sdk-sources")
        path = self.root / "source"
        path.write_bytes(b"good")
        self.assertTrue(fetch.matches(path, record(b"good")))
        self.assertFalse(fetch.matches(path, record(b"evil")))

    def test_sources_have_a_mirror(self):
        fetch = load("fetch-upstream-sdk-sources")
        gnu = {"filename": "gmp-6.3.0.tar.bz2", "url": "https://ftp.gnu.org/gnu/gmp/gmp-6.3.0.tar.bz2"}
        self.assertEqual(fetch.locations(gnu)[1], "https://mirrors.kernel.org/gnu/gmp/gmp-6.3.0.tar.bz2")
        name = "libssh-0.12.2.tar.xz"
        prefix = hashlib.blake2b(name.encode()).hexdigest()[:2]
        self.assertEqual(fetch.locations({"filename": name, "url": f"https://www.libssh.org/{name}"}),
                         [f"https://www.libssh.org/{name}",
                          f"https://distfiles.gentoo.org/distfiles/{prefix}/{name}"])

    def test_lane_artifact_name_matches_the_compiler_workflow(self):
        collect = load("collect-release-compilers")
        lane = {"group_id": "gnu", "host": "linux-x86_64", "target_profile": "pc-x86_64"}
        # Artifact of run 50667482041.
        self.assertEqual(
            collect.lane_artifact(lane, 50667482041, 1),
            "native-v2-26d447f25a97b9048373cecf3fbb2a8b19c8e7e28a193a260b9524995b4df9e9-50667482041-1")

    def test_package_must_match_its_signed_record_exactly(self):
        collect = load("collect-release-compilers")
        (self.root / "a").write_bytes(b"package")
        collect.check_files(self.root, {"a": record(b"package")})
        with self.assertRaises(SystemExit):
            collect.check_files(self.root, {"a": record(b"changed")})
        (self.root / "extra").write_bytes(b"")
        with self.assertRaises(SystemExit):
            collect.check_files(self.root, {"a": record(b"package")})

    def test_archives_do_not_depend_on_the_building_account(self):
        clear = load("clear-archive-owners").clear_owners

        def archive(owner):
            names = f"{'//':<48}{6:<10}`\n".encode() + b"a.o/\n\n"
            member = f"{'/0':<16}{1796656908:<12}{owner:<6}{owner:<6}{100644:<8}{3:<10}`\n".encode()
            return b"!<arch>\n" + names + member + b"abc\n"

        self.assertNotEqual(archive(1000), archive(1001))
        self.assertEqual(clear(archive(1000)), archive(0))
        self.assertEqual(clear(archive(1001)), archive(0))
        for broken in (b"ELF", archive(0)[:-2], archive(0) + b"x"):
            with self.assertRaises(ValueError):
                clear(broken)

    def test_build_paths_in_the_sdk_are_found(self):
        check = load("check-upstream-sdk")
        (self.root / "clean.h").write_text("/* from 'rom/exec/exec.conf' */")
        self.assertEqual(check.build_paths(self.root, ["/build/work"]), [])
        (self.root / "lib.a").write_bytes(b"\0/build/work/source.c\0")
        (self.root / "link").symlink_to("/build/work/lib.a")
        self.assertEqual(len(check.build_paths(self.root, ["/build/work"])), 2)

    def test_every_locked_source_has_licences_or_is_not_in_the_sdk(self):
        licenses = load("write-sdk-licenses")
        rows = licenses.load_sources(ROOT, ROOT / "toolchains/upstream-sdk-sources.json", "pc-x86_64")
        components = {source["component"] for _, source, _ in rows}
        self.assertIn("gcc", components)
        self.assertNotIn("softfloat", components)
        rows = licenses.load_sources(ROOT, ROOT / "toolchains/upstream-sdk-sources.json", "raspi-armhf")
        self.assertEqual({source["component"] for _, source, _ in rows}, components | {"softfloat"})
        lock = json.loads((ROOT / "toolchains/upstream-sdk-sources.json").read_text())
        for change in (lambda: lock["licenses"].popitem(), lambda: lock["not_in_sdk"].append("other.tar.gz")):
            change()
            changed = self.root / "lock.json"
            changed.write_text(json.dumps(lock))
            with self.assertRaises(SystemExit):
                licenses.load_sources(ROOT, changed, "pc-x86_64")

    def test_licences_come_from_the_archive_and_none_may_be_missing(self):
        licenses = load("write-sdk-licenses")
        archive = self.root / "x-1.tar.gz"
        with tarfile.open(archive, "w:gz") as output:
            for name, data in (("x-1/LICENSE", b"terms"), ("x-1/EMPTY", b"")):
                entry = tarfile.TarInfo(name)
                entry.size = len(data)
                output.addfile(entry, io.BytesIO(data))
            link = tarfile.TarInfo("x-1/LINK")
            link.type, link.linkname = tarfile.SYMTYPE, "LICENSE"
            output.addfile(link)
        licenses.extract(archive, ["x-1/LICENSE"], self.root / "good")
        self.assertEqual((self.root / "good/LICENSE").read_bytes(), b"terms")
        for number, members in enumerate((["x-1/COPYING"], ["x-1/EMPTY"], ["x-1/LINK"], [])):
            with self.assertRaises(SystemExit):
                licenses.extract(archive, members, self.root / f"bad{number}")

    def test_licences_come_from_a_zip_archive(self):
        licenses = load("write-sdk-licenses")
        archive = self.root / "x-1.zip"
        with zipfile.ZipFile(archive, "w") as output:
            output.writestr("x-1/LICENSE", b"terms")
            output.writestr("x-1/EMPTY", b"")
        licenses.extract(archive, ["x-1/LICENSE"], self.root / "good")
        self.assertEqual((self.root / "good/LICENSE").read_bytes(), b"terms")
        for number, members in enumerate((["x-1/COPYING"], ["x-1/EMPTY"])):
            with self.assertRaises(SystemExit):
                licenses.extract(archive, members, self.root / f"bad{number}")

    def test_licence_readme_names_the_patched_sources(self):
        rows = [{"component": "a", "version": "1", "url": "https://example.org/a",
                 "patches": ["x/a-1.diff", "x/a-2.diff"]},
                {"component": "b", "version": "2", "url": "https://example.org/b", "patches": []}]
        text = load("write-sdk-licenses").readme(rows, "c" * 40, "2026-12-07")
        self.assertIn("| `a/` | 1 | <https://example.org/a> | `x/a-1.diff`, `x/a-2.diff` |", text)
        self.assertIn("| `b/` | 2 | <https://example.org/b> | not changed |", text)
        self.assertIn(f"commit `{'c' * 40}`\n(2026-12-07)", text)

    def test_every_patch_of_a_source_is_found_in_the_checkout(self):
        licenses = load("write-sdk-licenses")
        ports = self.root / "libs/x"
        ports.mkdir(parents=True)
        for name in ("x-1-aros-b.diff", "x-1-aros-a.diff", "x-10-aros.diff", "xy-1-aros.diff"):
            (ports / name).touch()
        source = {"filename": "x-1.tar.xz"}
        expected = ["libs/x/x-1-aros-a.diff", "libs/x/x-1-aros-b.diff"]
        self.assertEqual(licenses.patches(source, self.root), expected)
        self.assertEqual(licenses.patches(source | {"patch": expected[0]}, self.root), expected)
        with self.assertRaises(SystemExit):
            licenses.patches(source | {"patch": "libs/x/x-1-missing.diff"}, self.root)

    def write_index(self, sdk_commit):
        release = self.root / "release"
        release.mkdir()
        packages = {}
        for name in ("compiler.tar.xz", "aros-sdk-x.tar.xz", "aros-toolchains-v1.2.3-sources.tar.xz"):
            data = name.encode()
            (release / name).write_bytes(data)
            packages[name] = {"archive": name, "sha256": record(data)["sha256"], "bytes": len(data)}
        (release / "aros-sdk-x.json").write_text(json.dumps(packages["aros-sdk-x.tar.xz"] | {
            "archive_root": "sdk", "target": "pc-x86_64", "target_triple": "x86_64-aros", "compiler_flags": ["-m64"],
            "source_commit": sdk_commit}))
        compilers = self.root / "compilers.json"
        compilers.write_text(json.dumps({
            "run_id": 1, "run_attempt": 1, "producer_commit": "a" * 40, "tools_commit": "b" * 40,
            "source_commit": "c" * 40, "packages": [packages["compiler.tar.xz"] | {
                "archive_root": "toolchain", "host": "linux-x86_64", "profile": "pc-x86_64"}]}))
        return release, subprocess.run(
            [sys.executable, "-B", str(TOOLCHAIN / "write-release-index.py"), "--tag", "v1.2.3",
             "--compilers", str(compilers), "--release-dir", str(release),
             "--notes", str(self.root / "notes.md")], capture_output=True, text=True, check=False)

    def test_index_and_checksums_cover_every_file(self):
        release, result = self.write_index("c" * 40)
        self.assertEqual(result.returncode, 0, result.stderr)
        index = json.loads((release / "release-index.json").read_text())
        self.assertEqual(index["upstream"]["commit"], "c" * 40)
        self.assertEqual(index["sdks"][0]["compiler_flags"], ["-m64"])
        self.assertEqual(index["sources"]["archive_root"], "aros-toolchains-v1.2.3-sources")
        listed = {line.split("  ")[1] for line in (release / "SHA256SUMS").read_text().splitlines()}
        self.assertEqual(listed, {path.name for path in release.iterdir()} - {"SHA256SUMS"})

    def test_index_refuses_an_sdk_from_another_commit(self):
        _, result = self.write_index("d" * 40)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("different AROS commits", result.stderr)


if __name__ == "__main__":
    unittest.main()

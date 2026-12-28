#!/usr/bin/env python3
"""Write release-index.json, SHA256SUMS and the release notes."""

import argparse
import hashlib
import json
from pathlib import Path
import sys


def measure(path):
    with path.open("rb") as handle:
        digest = hashlib.file_digest(handle, "sha256").hexdigest()
    return {"archive": path.name, "sha256": digest, "bytes": path.stat().st_size}


def describe(family, packages, sdks):
    """The part of the release notes about one compiler family."""
    own = [package for package in packages if package["family"] == family]
    versions = sorted({(package["compiler_version"], package.get("binutils_version")) for package in own})
    names = ", ".join(f"GCC {version}, binutils {binutils}" if family == "gnu" else f"LLVM {version}"
                      for version, binutils in versions)
    profiles, hosts = (", ".join(sorted({package[key] for package in own})) for key in ("profile", "host"))
    targets = ", ".join(sorted(sdk["target"] for sdk in sdks if sdk["family"] == family))
    return (f"- **{names}**: compilers for {profiles} on {hosts}"
            + (f"; SDKs for {targets}" if targets else "") + ".\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--compilers", type=Path, required=True)
    parser.add_argument("--release-dir", type=Path, required=True)
    parser.add_argument("--notes", type=Path, required=True)
    options = parser.parse_args()
    root = options.release_dir
    compilers = json.loads(options.compilers.read_text())

    sdks = [json.loads(path.read_text()) for path in sorted(root.glob("aros-sdk-*.json"))]
    name = f"aros-toolchains-{options.tag}-sources"
    sources = measure(root / f"{name}.tar.xz") | {"archive_root": name}
    for record in [*compilers["packages"], *sdks]:
        measured = measure(root / record["archive"])
        if any(measured[key] != record[key] for key in measured):
            sys.exit(f"error: {record['archive']} differs from its record")
    if not sdks or {sdk["source_commit"] for sdk in sdks} != {compilers["source_commit"]}:
        sys.exit("error: compilers and SDK come from different AROS commits")

    index = {
        "schema": "aros-toolchains-release-v1",
        "release": options.tag,
        "upstream": {"repository": "aros-development-team/AROS", "commit": compilers["source_commit"]},
        "compiler_run": {key: compilers[key] for key in
                         ("run_id", "run_attempt", "producer_commit", "tools_commit")},
        "compilers": compilers["packages"],
        "sdks": [{key: sdk[key] for key in
                  ("archive", "archive_root", "family", "compiler_version", "target", "target_triple", "compiler_flags",
                   "sha256", "bytes")} for sdk in sdks],
        "sources": sources,
    }
    (root / "release-index.json").write_text(json.dumps(index, indent=2) + "\n")
    files = sorted(path for path in root.iterdir() if path.name != "SHA256SUMS")
    (root / "SHA256SUMS").write_text("".join(f"{measure(path)['sha256']}  {path.name}\n" for path in files))

    contents = "".join(describe(family, compilers["packages"], sdks)
                       for family in sorted({package["family"] for package in compilers["packages"]}))
    options.notes.write_text(f"""\
Cross compilers and C/C++ SDKs for AROS, built from upstream
[AROS {compilers['source_commit'][:10]}](https://github.com/aros-development-team/AROS/commit/{compilers['source_commit']}).

{contents}
Every compiler and every SDK was built twice, byte-identical. The SDKs come from upstream's `make sdk`. \
C and C++ programs link against them in place and after a move. Use an SDK with the compiler it was built \
with, and compile with the target options that `release-index.json` lists as `compiler_flags`.

- **Corresponding source** in `{sources['archive']}`.

`release-index.json` lists every archive with its size and SHA-256. Verify a download with
`gh attestation verify FILE --repo metaneutrons/aros-toolchains`.
""")


if __name__ == "__main__":
    main()

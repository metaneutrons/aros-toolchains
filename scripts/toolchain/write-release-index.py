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
                  ("archive", "archive_root", "target", "target_triple", "compiler_flags",
                   "sha256", "bytes")} for sdk in sdks],
        "sources": sources,
    }
    (root / "release-index.json").write_text(json.dumps(index, indent=2) + "\n")
    files = sorted(path for path in root.iterdir() if path.name != "SHA256SUMS")
    (root / "SHA256SUMS").write_text("".join(f"{measure(path)['sha256']}  {path.name}\n" for path in files))

    profiles = sorted({package["profile"] for package in compilers["packages"]})
    hosts = sorted({package["host"] for package in compilers["packages"]})
    options.notes.write_text(f"""\
GNU cross compilers (GCC 16.2.0, binutils 2.47) and a C/C++ SDK for AROS, built from upstream
[AROS {compilers['source_commit'][:10]}](https://github.com/aros-development-team/AROS/commit/{compilers['source_commit']}).

- **Compilers** for {', '.join(profiles)} on {', '.join(hosts)}. Each package was built twice, byte-identical.
- **SDK** for {', '.join(sdk['target'] for sdk in sdks)}, built twice with upstream's `make sdk`, byte-identical. \
C and C++ programs link against it in place and after a move. \
Compile with the target options that `release-index.json` lists as `compiler_flags`.
- **Corresponding source** in `{sources['archive']}`.

`release-index.json` lists every archive with its size and SHA-256. Verify a download with
`gh attestation verify FILE --repo metaneutrons/aros-toolchains`.
""")


if __name__ == "__main__":
    main()

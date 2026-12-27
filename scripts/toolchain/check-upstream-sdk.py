#!/usr/bin/env python3
"""Link C and C++ programs against a finished SDK, in place and after a move.

The programs must be byte-identical for both locations, must be AROS ELF files,
and must take their headers and target libraries from the SDK or the compiler.
The SDK must not name the directories it was built in.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

ELF_MACHINES = {"x86_64-aros": 62, "aarch64-aros": 183, "arm-aros": 40, "riscv-aros": 243}
ELFOSABI_AROS = 15
# The C and C++ drivers of a compiler package.
DRIVERS = {"gnu": ("{triple}-gcc", "{triple}-g++"), "llvm": ("bin/clang", "bin/clang++")}


def fail(message):
    sys.exit(f"error: {message}")


def sha256(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def build_paths(sdk, prefixes):
    """Files of the SDK that name one of its build directories."""
    needles = [os.fsencode(prefix) for prefix in prefixes]
    found = []
    for path in sorted(sdk.rglob("*")):
        if path.is_symlink():
            target = os.readlink(path)
            if os.path.isabs(target) or not path.exists():
                found.append(f"{path.relative_to(sdk)} -> {target}")
        elif path.is_file():
            data = path.read_bytes()
            if any(needle in data for needle in needles):
                found.append(str(path.relative_to(sdk)))
    return found


def check_elf(path, machine):
    header = path.read_bytes()[:20]
    if header[:4] != b"\x7fELF" or header[7] != ELFOSABI_AROS:
        fail(f"{path.name} is not an AROS ELF file")
    order = "<" if header[5] == 1 else ">"
    if struct.unpack(f"{order}H", header[18:20])[0] != machine:
        fail(f"{path.name} is for another machine")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk", type=Path, required=True)
    parser.add_argument("--toolchain", type=Path, required=True)
    parser.add_argument("--family", choices=sorted(DRIVERS), required=True)
    parser.add_argument("--triple", choices=sorted(ELF_MACHINES), required=True)
    parser.add_argument("--flags", required=True, help="the target options AROS is built with")
    parser.add_argument("--probes", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--forbidden-prefix", action="append", default=[])
    parser.add_argument("--report", type=Path, required=True)
    options = parser.parse_args()

    leaked = build_paths(options.sdk, options.forbidden_prefix)
    if leaked:
        fail("the SDK names its build directories: " + ", ".join(leaked[:20]))

    options.work_dir.mkdir(parents=True)
    moved = options.work_dir / "moved sdk" / "sdk"
    shutil.copytree(options.sdk, moved, symlinks=True)
    links = {}
    c_driver, cxx_driver = DRIVERS[options.family]
    for language, driver, source in (
        ("c", c_driver, "application.c"),
        ("cxx", cxx_driver, "application.cpp"),
    ):
        digests = set()
        for place, root in (("original", options.sdk), ("moved", moved)):
            output = options.work_dir / f"{place}-{language}.elf"
            command = [
                str(options.toolchain / driver.format(triple=options.triple)),
                f"--sysroot={root}", *options.flags.split(), "-O2",
                # A fixed name keeps the source path out of the comparison.
                "-x", "c" if language == "c" else "c++", str(options.probes / source),
                "-x", "none", "-o", str(output),
            ]
            result = subprocess.run(command, capture_output=True, text=True, check=False)
            if result.returncode:
                fail(f"{place} {language} link failed:\n{' '.join(command)}\n{result.stderr}")
            check_elf(output, ELF_MACHINES[options.triple])
            digests.add(sha256(output))
        if len(digests) != 1:
            fail(f"the {language} program changes when the SDK is moved")
        links[language] = digests.pop()
    options.report.write_text(
        json.dumps({"schema": "aros-upstream-sdk-checks-v1", "links": links}, indent=2) + "\n"
    )


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Fetch every locked third-party source of the compilers and the SDK.

The result is the directory that upstream's build expects in
--with-portssources, so the build finds each archive and downloads nothing.
"""

import argparse
import hashlib
import json
from pathlib import Path
import sys
import time
import urllib.request

ATTEMPTS = 4
# GitHub's runners cannot always reach every project's server. The lock's size
# and SHA-256 decide which bytes are accepted, so the host does not matter.
GNU, GNU_MIRROR = "https://ftp.gnu.org/gnu/", "https://mirrors.kernel.org/gnu/"
GENTOO = "https://distfiles.gentoo.org/distfiles"


def load(repository, lock_path, family=None):
    """The locked sources of one compiler family, or of all of them."""
    lock = json.loads(lock_path.read_text())
    if lock["schema"] != "aros-upstream-sdk-sources-v1":
        sys.exit("error: unsupported SDK source lock")
    compiler_locks = lock["compiler_source_locks"]
    directories = lock["directories"]
    entries = {}
    for name in [family] if family else sorted(compiler_locks):
        compiler = json.loads((repository / compiler_locks[name]).read_text())
        seen = set()
        for source in compiler["sources"] + lock["sources"]:
            relative = Path(directories.get(source["filename"], ""), source["filename"])
            if relative.is_absolute() or ".." in relative.parts or relative in seen:
                sys.exit(f"error: unsafe or duplicate source {relative}")
            seen.add(relative)
            known = entries.setdefault(relative, source)
            if (known["sha256"], known["size"]) != (source["sha256"], source["size"]):
                sys.exit(f"error: the compiler locks disagree about {relative}")
    unknown = set(directories) - {path.name for path in entries}
    if unknown:
        sys.exit(f"error: directories name unlocked sources: {sorted(unknown)}")
    return entries


def matches(path, source):
    if not path.is_file() or path.stat().st_size != source["size"]:
        return False
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest() == source["sha256"]


def locations(source):
    """The locked URL and a mirror, to be tried in turn.

    Gentoo keeps many source archives under their file name, below the first
    byte of the name's BLAKE2b digest.
    """
    url, name = source["url"], source["filename"]
    if url.startswith(GNU):
        return [url, GNU_MIRROR + url.removeprefix(GNU)]
    return [url, f"{GENTOO}/{hashlib.blake2b(name.encode()).hexdigest()[:2]}/{name}"]


def fetch(path, source):
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(path.name + ".partial")
    urls = locations(source)
    for attempt in range(1, ATTEMPTS + 1):
        url = urls[(attempt - 1) % len(urls)]
        request = urllib.request.Request(url, headers={"User-Agent": "aros-toolchains"})
        try:
            with urllib.request.urlopen(request, timeout=120) as response, partial.open("wb") as out:
                remaining = source["size"] + 1
                while remaining and (block := response.read(min(1 << 20, remaining))):
                    out.write(block)
                    remaining -= len(block)
            if matches(partial, source):
                partial.rename(path)
                return True
            problem = "size or SHA-256 differs from the lock"
        except OSError as error:
            problem = str(error)
        print(f"{url}: attempt {attempt}: {problem}", file=sys.stderr)
        partial.unlink(missing_ok=True)
        if attempt < ATTEMPTS:
            time.sleep(5 * attempt)
    return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lock", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    options = parser.parse_args()
    repository = Path(__file__).resolve().parents[2]
    missing = []
    for relative, source in sorted(load(repository, options.lock).items()):
        path = options.output_dir / relative
        if matches(path, source) or fetch(path, source):
            print(f"{source['sha256']}  {relative}", flush=True)
        else:
            missing.append(source["url"])
    if missing:
        sys.exit("error: cannot fetch " + ", ".join(missing))


if __name__ == "__main__":
    main()

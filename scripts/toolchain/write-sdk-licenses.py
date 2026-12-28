#!/usr/bin/env python3
"""Put the licences of the third-party code in an SDK into its licenses/ directory.

The files come from the locked source archives. `licenses` in the SDK source
lock names them; a source without any must be listed in `not_in_sdk`, one that
only some targets use also in `only_in_sdk`. The README says which sources AROS
patches before it builds them.
"""

import argparse
import importlib.util
import json
from pathlib import Path
import shutil
import tarfile
import zipfile


def fail(message):
    raise SystemExit(f"error: {message}")


def load_sources(repository, lock_path, family, target):
    """The locked sources that end up in one SDK, as (path, source, members)."""
    script = Path(__file__).with_name("fetch-upstream-sdk-sources.py")
    spec = importlib.util.spec_from_file_location("fetch_upstream_sdk_sources", script)
    fetch = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fetch)
    lock = json.loads(lock_path.read_text())
    licenses, absent, limited = lock["licenses"], lock["not_in_sdk"], lock["only_in_sdk"]
    known = {path.name for path in fetch.load(repository, lock_path)}
    entries = {path.name: (path, source) for path, source in fetch.load(repository, lock_path, family).items()}
    if set(licenses) & set(absent):
        fail("a source both has licences and is not in the SDK")
    if set(licenses) | set(absent) != known:
        fail(f"licences do not match the locked sources: {sorted(set(licenses) ^ set(absent) ^ known)}")
    if set(limited) - set(licenses):
        fail("only_in_sdk names a source without licences")
    return [(*entries[name], members) for name, members in licenses.items()
            if name in entries and target in limited.get(name, [target])]


def extract(archive, members, output):
    names = [Path(member).name for member in members]
    if not members or len(set(names)) != len(names):
        fail(f"{archive.name}: no licence files or two of the same name")
    output.mkdir()
    missing = set(members)
    if archive.suffix == ".zip":
        with zipfile.ZipFile(archive) as source:
            for name in missing & set(source.namelist()):
                data = source.read(name)
                if not data:
                    fail(f"{archive.name}: {name} is empty")
                (output / Path(name).name).write_bytes(data)
                missing.remove(name)
        if missing:
            fail(f"{archive.name} lacks {sorted(missing)}")
        return
    with tarfile.open(archive) as source:
        for entry in source:
            if entry.name not in missing:
                continue
            if not entry.isfile() or not entry.size:
                fail(f"{archive.name}: {entry.name} is not a regular file with content")
            with (output / Path(entry.name).name).open("wb") as target:
                shutil.copyfileobj(source.extractfile(entry), target)
            missing.remove(entry.name)
            if not missing:
                return
    fail(f"{archive.name} lacks {sorted(missing)}")


def patches(source, checkout):
    """The AROS patches of a source, by the rule that names them after its archive.

    The compiler source lock holds one patch per source; a port may have more.
    """
    stem = source["filename"].partition(".tar.")[0].removesuffix(".zip")
    found = {path.relative_to(checkout).as_posix() for path in checkout.rglob("*.diff")
             if path.name.startswith(f"{stem}-")}
    locked = source.get("patch", [])
    for patch in [locked] if isinstance(locked, str) else locked:
        if patch not in found:
            fail(f"the AROS checkout lacks {patch}")
    return sorted(found)


def readme(rows, commit, date):
    lines = [
        "# Licences of the third-party code in this SDK",
        "",
        "AROS itself: see `LICENSE`, `LEGAL` and `ACKNOWLEDGEMENTS` one directory up. `LEGAL`",
        "lists the parts of AROS that are under another licence.",
        "",
        "| Directory | Version | Source archive | Changed by |",
        "|---|---|---|---|",
    ]
    for source in rows:
        patch = ", ".join(f"`{name}`" for name in source["patches"]) or "not changed"
        lines.append(f"| `{source['component']}/` | {source['version']} | <{source['url']}> | {patch} |")
    lines += [
        "",
        "Where the last column names patches, the source was modified for AROS before it was",
        f"built. The patches are files of aros-development-team/AROS at commit `{commit}`",
        f"({date}).",
        "",
        "The release that contains this SDK also has the complete source, including the patches.",
        "",
    ]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lock", type=Path, required=True)
    parser.add_argument("--family", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--ports-dir", type=Path, required=True)
    parser.add_argument("--source-dir", type=Path, required=True)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--source-date", required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    options = parser.parse_args()
    options.output_dir.mkdir()
    rows = []
    for path, source, members in load_sources(Path(__file__).resolve().parents[2], options.lock,
                                              options.family, options.target):
        extract(options.ports_dir / path, members, options.output_dir / source["component"])
        rows.append({**source, "patches": patches(source, options.source_dir)})
    rows.sort(key=lambda source: source["component"])
    (options.output_dir / "README.md").write_text(readme(rows, options.source_commit, options.source_date))


if __name__ == "__main__":
    main()

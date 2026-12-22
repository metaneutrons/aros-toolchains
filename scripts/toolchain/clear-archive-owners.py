#!/usr/bin/env python3
"""Set the owner of every member of the static libraries below a directory to 0.

`ar` records the numeric user and group of the account that built an object, so
the same objects give another library under another account. SOURCE_DATE_EPOCH
covers only the time. Nothing else in the libraries is changed.
"""

from pathlib import Path
import sys

MAGIC = b"!<arch>\n"
HEADER = 60
OWNERS = slice(28, 40)  # six digits user, six digits group


def clear_owners(data):
    """Return the archive with owner 0:0 in every member header."""
    if not data.startswith(MAGIC):
        raise ValueError("not an ar archive")
    data = bytearray(data)
    offset = len(MAGIC)
    while offset < len(data):
        header = data[offset:offset + HEADER]
        if len(header) != HEADER or header[58:] != b"`\n":
            raise ValueError(f"no member header at offset {offset}")
        # The table of long names has blank owner fields.
        if header[OWNERS].strip():
            data[offset + OWNERS.start:offset + OWNERS.stop] = b"0     0     "
        size = int(header[48:58])
        offset += HEADER + size + (size & 1)
    if offset != len(data):
        raise ValueError("truncated archive")
    return bytes(data)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: clear-archive-owners.py DIRECTORY")
    for path in sorted(Path(sys.argv[1]).rglob("*.a")):
        if path.is_symlink() or not path.is_file():
            continue
        before = path.read_bytes()
        try:
            after = clear_owners(before)
        except ValueError as error:
            sys.exit(f"error: {path}: {error}")
        if after != before:
            path.write_bytes(after)


if __name__ == "__main__":
    main()

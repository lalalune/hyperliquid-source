"""Inventory the archived Rust graph, including native sources and the three path modules."""
from hashlib import sha256
from pathlib import Path
import os
import sys
import tarfile


def filesystem(root):
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            yield path.relative_to(root).as_posix(), b"link", os.fsencode(os.readlink(path))
        elif path.is_file():
            yield path.relative_to(root).as_posix(), b"file", path.read_bytes()


def archive():
    with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as source:
        for entry in source:
            if entry.issym():
                yield entry.name, b"link", os.fsencode(entry.linkname)
            elif entry.isfile():
                yield entry.name, b"file", source.extractfile(entry).read()
            elif not entry.isdir():
                raise ValueError(entry.name)


if __name__ == "__main__":
    entries = filesystem(Path(sys.argv[1])) if len(sys.argv) == 2 else archive()
    rows = sorted((n, k, sha256(b).hexdigest()) for n, k, b in entries)
    data = b"".join(k + b" " + h.encode() + b"  " + n.encode() + b"\n" for n, k, h in rows)
    print(len(rows), sha256(data).hexdigest())

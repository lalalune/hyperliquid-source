"""Extract the files a frozen repository census pins from its own commit."""
import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# A partial clone must report a missing object instead of fetching it.
ENV = dict(os.environ, GIT_NO_LAZY_FETCH="1")


def commit_available(commit):
    """False only in a shallow clone: a full clone must hold the pinned commit."""
    def git(*args):
        return subprocess.run(["git", "-C", str(ROOT), *args], env=ENV, capture_output=True)

    if git("cat-file", "-e", commit + "^{commit}").returncode == 0:
        return True
    if git("rev-parse", "--is-shallow-repository").stdout.strip() == b"true":
        return False
    raise ValueError("pinned commit is missing from a full clone: " + commit)


def extract(commit, prefixes, destination):
    """Write every blob of `commit` whose path starts with one of `prefixes`.

    Blobs are written raw, so a Git LFS file stays the pointer the commit holds.
    """
    if isinstance(prefixes, str):
        prefixes = (prefixes,)
    prefixes = tuple(prefixes)
    if not prefixes or any(type(prefix) is not str or not prefix for prefix in prefixes):
        raise ValueError("prefixes must be non-empty strings")
    listing = subprocess.run(
        ["git", "-C", str(ROOT), "ls-tree", "-r", "-z", "--full-tree", commit],
        env=ENV, check=True, capture_output=True,
    ).stdout.decode("utf-8")
    selected = []
    for entry in listing.split("\0")[:-1]:
        meta, path = entry.split("\t", 1)
        if not path.startswith(prefixes):
            continue
        if path.startswith("/") or ".." in Path(path).parts:
            raise ValueError("unsafe path in pinned tree: %s" % path)
        mode, kind, oid = meta.split()
        if kind != "blob" or mode == "120000":
            raise ValueError("not a regular file at %s: %s" % (commit, path))
        selected.append((path, oid))
    blobs = subprocess.run(
        ["git", "-C", str(ROOT), "cat-file", "--batch"], env=ENV, check=True,
        input="".join(oid + "\n" for _, oid in selected).encode("ascii"),
        capture_output=True,
    ).stdout
    position = 0
    for path, oid in selected:
        end = blobs.index(b"\n", position)
        header = blobs[position:end].decode("ascii").split()
        if header[:2] != [oid, "blob"]:
            raise ValueError("object unavailable for %s: %s" % (path, " ".join(header)))
        position = end + 1
        size = int(header[2])
        target = Path(destination) / path
        target.parent.mkdir(parents=True, exist_ok=True)
        root = Path(destination).resolve()
        if Path(os.path.commonpath([root, target.resolve()])) != root:
            raise ValueError("pinned path escapes destination: %s" % path)
        target.write_bytes(blobs[position:position + size])
        position += size + 1
    return len(selected)

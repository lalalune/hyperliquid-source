"""Recover either exact codec snapshot in a fresh destination."""
import argparse
from hashlib import sha256
from pathlib import Path
import subprocess

if not __debug__:
    raise SystemExit("Assertions required")
HERE = Path(__file__).resolve().parent
PATH = Path("src/node115-db/src/block_reader/block_contents")
MODERN = {
    "zstd.rs": "7aea6476f73af3a12a78d8c3e13440c3b84742c0fea818d7cd6ad5d98f776b59",
    "zstd/sequences.rs": "669b8a66b142a1d925b738bf18c7d1c92e18f56c50a32b05c8cdbe2c8cb6b8f4",
    "zstd/fse.rs": "84786c51db7d04a8c976be6f51e221956021d6a402e94a94819417bbebe12457",
    "zstd/literals.rs": "56d35dd773c6938db8089f39c84cd49fc902a61b72612a9e9cbd96926d5b41bc",
}
RAW = {
    **MODERN,
    "zstd.rs": "97981d04791a4dbbd8b9f59a0eb92c314ade89218f362f4ed0ffa019cded5b98",
    "zstd/sequences.rs": "4ff018b736db76d476980eaea989e91b666346a927d4169bd66cd1e7980e3526",
}


def bound(file, digest):
    data = file.read_bytes()
    assert sha256(data).hexdigest() == digest, file
    return data


def restore(root, dest, forward=False, unchanged=Path(".")):
    before, after = (MODERN, RAW) if forward else (RAW, MODERN)
    patch = bound(HERE/"raw.patch", "b114ce935f0d9b7860a9915f09ecce3415161943fc15e8fb66aea878f5d6c686")
    dest.mkdir()
    scratch = dest/PATH
    (scratch/"zstd").mkdir(parents=True)
    for path, digest in before.items():
        source = root/PATH/path
        if not source.is_file() and MODERN[path] == RAW[path]:
            source = unchanged/PATH/path
        (scratch/path).write_bytes(bound(source, digest))
    reverse = [] if forward else ["-R"]
    subprocess.run(["patch", "-s", "-f", "-p1", *reverse], cwd=scratch, input=patch, check=True)
    for path, digest in after.items():
        bound(scratch/path, digest)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument("destination", type=Path, help="fresh directory in an existing parent")
    ap.add_argument("--source", type=Path, default=Path("."))
    ap.add_argument("--unchanged", type=Path, default=Path("."), help="base of a partial source staging tree")
    ap.add_argument("--forward", action="store_true", help="from modern43 to rawdict44")
    args = ap.parse_args()
    restore(args.source, args.destination, args.forward, args.unchanged)
    print("verified four sources for", "rawdict44" if args.forward else "modern43")

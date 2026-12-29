#!/usr/bin/env python3
"""Record or verify the complete offline check and package hashes."""
import argparse
from hashlib import sha256
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
FILES = ("README.md", "check.sh", "compare.py", "offline.log", "replay.py",
         "src/main.rs", "src/tests.rs", "tests/fixtures.rs")


def manifest():
    return "".join(f"{sha256((HERE / f).read_bytes()).hexdigest()}  {f}\n"
                   for f in FILES).encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("record", "verify"))
    parser.add_argument("node", nargs="?", type=Path, default=Path("/tmp/neon_758_hl/hl-node"))
    args = parser.parse_args()
    log = HERE / "offline.log"
    hashes = HERE / "MANIFEST.sha256"
    if args.mode == "verify" and hashes.read_bytes() != manifest():
        sys.exit("MANIFEST.sha256 mismatch")
    result = subprocess.run([HERE / "check.sh", args.node.resolve()], stdout=subprocess.PIPE)
    sys.stdout.buffer.write(result.stdout)
    result.check_returncode()
    if args.mode == "record":
        log.write_bytes(result.stdout)
        hashes.write_bytes(manifest())
    elif result.stdout != log.read_bytes():
        sys.exit("offline.log mismatch")


if __name__ == "__main__":
    main()

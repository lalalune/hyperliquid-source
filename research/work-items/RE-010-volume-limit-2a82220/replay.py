#!/usr/bin/env python3
"""Record or reproduce the deterministic check.sh transcript."""
import argparse
import hashlib
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
LOG = HERE / "offline.log"
MANIFEST = HERE / "MANIFEST.sha256"
FILES = ("README.md", "check.sh", "compare.py", "offline.log", "replay.py",
         "src/main.rs", "src/tests.rs", "tests/fixtures.rs")


def manifest():
    return "".join(f"{hashlib.sha256((HERE / path).read_bytes()).hexdigest()}  {path}\n"
                   for path in FILES).encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["record", "verify"])
    parser.add_argument("node", nargs="?", type=Path, default=Path("/tmp/neon_758_hl/hl-node"))
    args = parser.parse_args()
    if args.mode == "verify" and manifest() != MANIFEST.read_bytes():
        raise SystemExit("MANIFEST.sha256 mismatch")
    result = subprocess.run([HERE / "check.sh", args.node.resolve(strict=True)],
                            cwd=HERE, stdout=subprocess.PIPE)
    sys.stdout.buffer.write(result.stdout)
    sys.stdout.buffer.flush()
    if result.returncode:
        raise SystemExit(result.returncode)
    if args.mode == "record":
        LOG.write_bytes(result.stdout)
        MANIFEST.write_bytes(manifest())
        print("Recorded offline.log and MANIFEST.sha256")
    elif result.stdout != LOG.read_bytes():
        raise SystemExit("offline.log mismatch")
    else:
        print("Verified offline.log and MANIFEST.sha256")


if __name__ == "__main__":
    main()

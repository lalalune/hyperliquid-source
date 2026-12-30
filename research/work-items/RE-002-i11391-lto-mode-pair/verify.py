#!/usr/bin/env python3
"""Replay this packet: compare both LTO build roots with #115 and check the manifest.

    python3 verify.py [BUILD_ROOT [BUILD_ROOT2]]

Defaults: work/i11391-lto and work/i11391-lto2 (produced by lto_build.sh).
Static only; neither the target nor the harness executables are run.
"""
import hashlib
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def main(argv):
    roots = argv or [str(ROOT / "work/i11391-lto"), str(ROOT / "work/i11391-lto2")]
    if subprocess.run([sys.executable, "-B", str(HERE / "lto_compare.py"), *roots]).returncode:
        print("FAILED: lto_compare.py")
        return 1
    assert sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (HERE / "MANIFEST.sha256").read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")) == ['README.md', 'lto-modes.json', 'lto_build.sh', 'lto_compare.py', 'verify.py']
    for line in (HERE / "MANIFEST.sha256").read_text().splitlines():
        digest, name = line.split(maxsplit=1)
        if hashlib.sha256((HERE / name).read_bytes()).hexdigest() != digest:
            print("MANIFEST mismatch:", name)
            return 1
    print("verify OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

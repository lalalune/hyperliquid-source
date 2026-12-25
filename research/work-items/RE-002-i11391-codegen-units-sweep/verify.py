#!/usr/bin/env python3
"""Replay this packet: compare both codegen-units build roots with #115 and check the manifest.

    python3 verify.py [BUILD_ROOT [BUILD_ROOT2]]

Defaults: work/i11391-cgu and work/i11391-cgu2 (produced by cgu_build.sh).
Static only; neither the target nor the harness executables are run.
"""
import hashlib
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def main(argv):
    roots = argv or [str(ROOT / "work/i11391-cgu"), str(ROOT / "work/i11391-cgu2")]
    if subprocess.run([sys.executable, "-B", str(HERE / "cgu_compare.py"), *roots]).returncode:
        print("FAILED: cgu_compare.py")
        return 1
    if subprocess.run([sys.executable, "-B", str(HERE / "tokio_dealloc_check.py")]).returncode:
        print("FAILED: tokio_dealloc_check.py")
        return 1
    manifest = {}
    for line in (HERE / "MANIFEST.sha256").read_text().splitlines():
        parts = line.split("  ", 1)
        if len(parts) != 2 or parts[1] in manifest:
            print("MANIFEST line malformed or duplicate:", line)
            return 1
        manifest[parts[1]] = parts[0]
    actual = {p.name for p in HERE.iterdir() if p.is_file() and p.name != "MANIFEST.sha256"}
    if set(manifest) != actual:
        print("MANIFEST file set mismatch:", sorted(set(manifest) ^ actual))
        return 1
    for name, digest in manifest.items():
        if hashlib.sha256((HERE / name).read_bytes()).hexdigest() != digest:
            print("MANIFEST mismatch:", name)
            return 1
    print("verify OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

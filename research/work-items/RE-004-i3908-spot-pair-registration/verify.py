#!/usr/bin/env python3
"""Re-derive this packet from the pinned #115 bytes: emulate.py --verify and --self-test, then the manifest."""
import hashlib
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import emulate  # noqa: E402

if __name__ == "__main__":
    status = emulate.main(["--verify"])
    status |= emulate.main(["--self-test"])
    manifest = {}
    for line in (HERE / "MANIFEST.sha256").read_text().splitlines():
        parts = line.split("  ", 1)
        if len(parts) != 2 or parts[1] in manifest:
            print("manifest line malformed or duplicate:", line)
            status = 1
            continue
        manifest[parts[1]] = parts[0]
    actual = {p.name for p in HERE.iterdir() if p.is_file() and p.name != "MANIFEST.sha256"}
    if set(manifest) != actual:
        print("manifest file set mismatch:", sorted(set(manifest) ^ actual))
        status = 1
    for rel, digest in manifest.items():
        if hashlib.sha256((HERE / rel).read_bytes()).hexdigest() != digest:
            print("manifest mismatch:", rel)
            status = 1
    print("verify:", "ok" if status == 0 else "FAILED")
    sys.exit(status)

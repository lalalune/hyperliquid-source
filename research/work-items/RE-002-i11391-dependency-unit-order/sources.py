#!/usr/bin/env python3
"""Unpack the crates of harness/Cargo.lock from local cargo caches into a cargo directory source.

    python3 sources.py OUT CACHE...    # CACHE: a registry/cache/<index> directory, read only
    LOCK=FILE python3 sources.py ...   # another lock file

Every archive must have the SHA-256 that the lock file names. Nothing is downloaded; a crate
that no cache holds is an error."""
import hashlib
import json
import os
import sys
import tarfile
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main(out, caches):
    lock = tomllib.loads(Path(os.environ.get("LOCK", HERE / "harness/Cargo.lock")).read_text())["package"]
    for p in (p for p in lock if "checksum" in p):
        name = f"{p['name']}-{p['version']}"
        raw = next((r for c in caches for f in [Path(c, name + ".crate")] if f.is_file()
                    for r in [f.read_bytes()] if hashlib.sha256(r).hexdigest() == p["checksum"]), None)
        if raw is None:
            sys.exit(f"not in the given caches: {name}")
        dst = Path(out, name)
        if not dst.exists():
            Path(out).mkdir(parents=True, exist_ok=True)
            with tarfile.open(next(Path(c, name + ".crate") for c in caches if Path(c, name + ".crate").is_file())) as t:
                t.extractall(out, filter="data")
        (dst / ".cargo-checksum.json").write_text(json.dumps({"files": {}, "package": p["checksum"]}))
    print(f"{sum('checksum' in p for p in lock)} crates in {out}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:])

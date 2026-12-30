#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Re-derive the #115 tokenAnnotation answers and compare info-api with them.

1. Re-runs replay.py (the request closure 0x2a40320 with the token class 0x3c07600, the error
   drop and the annotation clone, the reply selector 0x2f00c30 on each result, and the outer
   future's first poll 0x2981000, all run from the pinned #115 ELF by tools/x86_115.py; static
   anchors for the path between them) and requires its output to equal observations.txt and the
   regenerated vectors.tsv to equal the SHA-256 pinned in MANIFEST.sha256.
2. Runs src/info-api/tests/token_annotation_115.rs, which answers the same requests with the
   info-api handler and compares status and body bytes.
"""
import hashlib
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    assert sha(ROOT / "artifacts/node/115/hl-node") == TARGET, "pinned #115 ELF digest"
    print(f"#115 ELF sha256 {TARGET}")
    pinned = {}
    assert sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (HERE / "MANIFEST.sha256").read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")) == ['README.md', 'controls.sh', 'observations.txt', 'offline.log', 'replay.py', 'vectors.tsv', 'verify.py']
    for line in (HERE / "MANIFEST.sha256").read_text().splitlines():
        digest, name = line.split(maxsplit=1)
        pinned[name.strip()] = digest
    run = subprocess.run([sys.executable, "-B", str(HERE / "replay.py")],
                         cwd=ROOT, capture_output=True, text=True, check=True)
    assert run.stdout == (HERE / "observations.txt").read_text(), "observations differ"
    print("replay.py output equals observations.txt")
    got = sha(HERE / "vectors.tsv")
    assert got == pinned["vectors.tsv"], f"vectors.tsv: {got} != pinned {pinned['vectors.tsv']}"
    print(f"vectors.tsv re-derived from #115, sha256 {got}")
    env = dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "work/target"))
    test = subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path",
         "src/info-api/Cargo.toml", "--test", "token_annotation_115"],
        cwd=ROOT, env=env, capture_output=True, text=True)
    lines = [l for l in test.stdout.splitlines() if l.startswith(("test ", "test result"))]
    print("\n".join(lines))
    assert test.returncode == 0 and "test result: ok. 2 passed" in test.stdout, test.stderr[-2000:]
    print("verify: ok")


if __name__ == "__main__":
    main()

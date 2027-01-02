#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Re-derive the five #115 userFees replies and compare the info-api writer with them.

1. Re-runs RE-012-i11361-user-fees-reply/verify.py --check (the #115 selector 0x2f00c30, arm 21,
   interpreted from the pinned ELF by tools/x86_115.py with its mutation controls) and requires
   its output to equal that packet's observations.txt; replies.tsv must keep the SHA-256 pinned
   in this packet's MANIFEST.sha256 (the copy the info-api test includes).
2. Runs src/info-api/tests/user_fees_115.rs, which rebuilds each payload as a UserFeesSnapshot
   and requires the #115 body byte for byte, from the writer and from InfoApiServer.
"""
import hashlib
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SRC = ROOT / "research/work-items/RE-012-i11361-user-fees-reply"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    if not (sha(ROOT / "artifacts/node/115/hl-node") == TARGET):
        raise AssertionError("pinned #115 ELF digest")
    print(f"#115 ELF sha256 {TARGET}")
    pinned = dict(reversed(line.split(maxsplit=1)) for line in
                  (HERE / "MANIFEST.sha256").read_text().splitlines())
    got = sha(SRC / "replies.tsv")
    if not (got == pinned["../RE-012-i11361-user-fees-reply/replies.tsv"]):
        raise AssertionError(f"replies.tsv {got}")
    print(f"replies.tsv sha256 {got}")
    run = subprocess.run([sys.executable, "-B", str(SRC / "verify.py"), "--check"],
                         cwd=ROOT, capture_output=True, text=True, check=True)
    if not (run.stdout == (SRC / "observations.txt").read_text()):
        raise AssertionError("observations differ")
    print("RE-012-i11361-user-fees-reply/verify.py --check equals its observations.txt")
    env = dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "work/target"))
    test = subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path",
         "src/info-api/Cargo.toml", "--test", "user_fees_115"],
        cwd=ROOT, env=env, capture_output=True, text=True)
    lines = [l for l in test.stdout.splitlines() if l.startswith(("test ", "test result"))]
    print("\n".join(lines))
    if not (test.returncode == 0 and "test result: ok. 3 passed" in test.stdout):
        raise AssertionError(test.stderr[-2000:])
    print("verify: ok")


if __name__ == "__main__":
    main()

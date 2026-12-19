#!/usr/bin/env python3
"""Re-derive the #115 subAccounts/subAccounts2 reply bytes and compare info-api with them.

1. Re-runs the two RE-012-i11361 replays (reply selector 0x2f00c30, arms 19 and 20, run
   from the pinned #115 ELF by tools/x86_115.py) and requires their observations to be
   reproduced and their vectors.tsv/rows.tsv to come out byte-identical to the pinned
   SHA-256 in each packet's MANIFEST.sha256.
2. Runs the info-api test that writes those replies with the info-api writers and the
   handler and requires byte equality (src/info-api/tests/sub_accounts_115.rs).
"""
import hashlib
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCES = ["RE-012-i11361-sub-accounts", "RE-012-i11361-sub-accounts2"]
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pins(packet):
    out = {}
    for line in (packet / "MANIFEST.sha256").read_text().splitlines():
        digest, name = line.split(maxsplit=1)
        out[name.strip()] = digest
    return out


def main():
    elf = ROOT / "artifacts/node/115/hl-node"
    assert sha(elf) == TARGET, "pinned #115 ELF digest"
    print(f"#115 ELF sha256 {TARGET}")
    for name in SOURCES:
        packet = ROOT / "research/work-items" / name
        pinned = pins(packet)
        run = subprocess.run([sys.executable, "-B", str(packet / "replay.py")],
                             cwd=ROOT, capture_output=True, text=True, check=True)
        assert run.stdout == (packet / "observations.txt").read_text(), f"{name}: observations differ"
        for f in ("vectors.tsv", "rows.tsv"):
            got = sha(packet / f)
            assert got == pinned[f], f"{name}/{f}: {got} != pinned {pinned[f]}"
            print(f"{name}/{f} re-derived from #115, sha256 {got}")
    env = dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "work/target"))
    test = subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path",
         "src/info-api/Cargo.toml", "--test", "sub_accounts_115"],
        cwd=ROOT, env=env, capture_output=True, text=True)
    lines = [l for l in test.stdout.splitlines() if l.startswith(("test ", "test result"))]
    print("\n".join(lines))
    assert test.returncode == 0 and "test result: ok. 3 passed" in test.stdout, test.stderr[-2000:]
    print("verify: ok")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Rust-side mutation controls for the derived receipt blobGasUsed: each edit must make
receipt_logs_115 fail.

Run from the repository root. The edited file is restored after each mutation.
"""
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path.cwd()
CRATE = ROOT / "src" / "evm-rpc"
MUTATIONS = [
    ("blob-count-ignored", "let blob_used = match tx.blob_count {", "let blob_used = match None::<u64> {"),
    ("blob-gas-for-every-type", "            None => None,\n            Some(count) => Some(",
     "            None => Some(0),\n            Some(count) => Some("),
    ("overflow-unchecked", "receipt_blob_gas_used(count)\n                    .ok_or_else(",
     "Some(count << 17)\n                    .ok_or_else("),
    ("blob-gas-per-blob-0x10000", "then_some(blob_count << 17)", "then_some(blob_count << 16)"),
    ("blob-gas-used-dropped", "{blob_used}{blob_price}", "{blob_price}"),
]


def test():
    env = dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "work" / "target"))
    cmd = ["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "receipt_logs_115"]
    return subprocess.run(cmd, cwd=CRATE, env=env, capture_output=True, text=True)


def main():
    path = CRATE / "src" / "handlers.rs"
    undetected = 0
    for name, old, new in MUTATIONS:
        original = path.read_text()
        assert original.count(old) == 1, name
        path.write_text(original.replace(old, new))
        try:
            run = test()
        finally:
            path.write_text(original)
        failed = [line.split()[1] for line in run.stdout.splitlines()
                  if line.startswith("test ") and line.rstrip().endswith("FAILED")]
        if run.returncode == 0:
            undetected += 1
            print("mutation %-26s NOT DETECTED" % name)
        else:
            print("mutation %-26s replay fails: %s" % (name, ", ".join(failed) or "build"))
    clean = test()
    print("unmutated replay:", "ok" if clean.returncode == 0 else "FAILED")
    return 1 if undetected or clean.returncode else 0


if __name__ == "__main__":
    sys.exit(main())

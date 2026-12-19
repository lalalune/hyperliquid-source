#!/usr/bin/env python3
"""Rust-side mutation controls for the receipt block read: each edit must make
receipt_block_read_115 fail.

Run from the repository root. The edited file is restored after each mutation.
"""
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path.cwd()
CRATE = ROOT / "src" / "evm-rpc"
MUTATIONS = [
    ("missing-block-is-null", "return Err(invalid_block_height(r.block_number));", "return Ok(None);"),
    ("height-from-tx-index", "invalid_block_height(r.block_number)", "invalid_block_height(r.tx_index)"),
    ("message-block-not-found", 'format!("invalid block height: {height}")', 'format!("block not found: {height}")'),
    ("code-32001", 'RpcError::new(JSONRPC_INTERNAL_ERROR, format!("invalid block height',
     'RpcError::new(-32001, format!("invalid block height'),
    ("hash-filter", "self.blocks_by_number.get(&r.block_number) else {",
     "self.blocks_by_number.get(&r.block_number).filter(|b| b.hash == r.block_hash) else {"),
]


def test():
    env = dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "work" / "target"))
    cmd = ["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "receipt_block_read_115"]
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
            print("mutation %-24s NOT DETECTED" % name)
        else:
            print("mutation %-24s replay fails: %s" % (name, ", ".join(failed) or "build"))
    clean = test()
    print("unmutated replay:", "ok" if clean.returncode == 0 else "FAILED")
    return 1 if undetected or clean.returncode else 0


if __name__ == "__main__":
    sys.exit(main())

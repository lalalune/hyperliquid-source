#!/usr/bin/env python3
"""Rust-side mutation controls for the #115 block-at read: each edit must make
block_number_missing_115 fail.

Run from the repository root. The edited file is restored after each mutation.
"""
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path.cwd()
CRATE = ROOT / "src" / "evm-rpc"
MUTATIONS = [
    ("missing-block-is-null", ".map(Some).ok_or_else(|| invalid_block_height(height))",
     ".map(Some).ok_or(()).or(Ok(None))"),
    ("head-comparison", "let Some(height) = selector.height(self.latest_block_number()) else {",
     "let Some(height) = selector.height(self.latest_block_number()).filter(|&h| h <= self.latest_block_number()) else {"),
    ("pending-reads-head", "BlockIdText::Number(sel) => crate::block_read::BlockSelector::from_number(sel)",
     "BlockIdText::Number(sel) => crate::block_read::BlockSelector::from_number(node115_block_number_text::NumberSelector { raw_mode: if sel.raw_mode == 4 { 0 } else { sel.raw_mode }, ..sel })"),
    ("unknown-hash-errors", "None => return Ok(\"null\".to_string()),\n                    },",
     "None => return Err(RpcError::invalid_params(\"unknown block hash\")),\n                    },"),
    ("message-block-not-found", 'format!("invalid block height: {height}")', 'format!("block not found: {height}")'),
]


def test():
    env = dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "work" / "target"))
    cmd = ["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "block_number_missing_115"]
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

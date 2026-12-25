#!/usr/bin/env python3
"""Rust-side mutation controls for the #115 by-hash block handlers: each edit must make
block_hash_missing_115 fail.

Run from the repository root. The edited file is restored after each mutation.
"""
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path.cwd()
CRATE = ROOT / "src" / "evm-rpc"
MUTATIONS = [
    ("known-hash-missing-null",
     "Some(&number) => self.read_block_115(crate::block_read::BlockSelector::Number(number)),",
     "Some(&number) => Ok(self.blocks_by_number.get(&number)),"),
    ("unknown-hash-error",
     "BlockSelector::Number(number)),\n            None => Ok(None),",
     "BlockSelector::Number(number)),\n            None => Err(RpcError::invalid_params(\"unknown block hash\")),"),
    ("block-swallows-error",
     "Ok(match self.backend.block_by_hash_115(&hash)? {\n                    Some(b) => self.format_block_json",
     "Ok(match self.backend.block_by_hash_115(&hash).ok().flatten() {\n                    Some(b) => self.format_block_json"),
    ("count-swallows-error",
     "Ok(match self.backend.block_by_hash_115(&hash)? {\n                    Some(b) => format!",
     "Ok(match self.backend.block_by_hash_115(&hash).ok().flatten() {\n                    Some(b) => format!"),
    ("system-txs-swallow-error",
     "let Some(blk) = self.backend.block_by_hash_115(&hash)? else",
     "let Some(blk) = self.backend.block_by_hash_115(&hash).ok().flatten() else"),
    ("tx-index-swallows-error",
     ".block_by_hash_115(&hash)?\n                    .and_then(|b| b.tx_hashes.get(idx))",
     ".block_by_hash_115(&hash).ok().flatten()\n                    .and_then(|b| b.tx_hashes.get(idx))"),
    ("lookup-before-index",
     "let hash = parse_hash32_param(params.first())?;\n                let idx = params",
     "let hash = parse_hash32_param(params.first())?;\n                let _ = self.backend.block_by_hash_115(&hash)?;\n                let idx = params"),
]


def test():
    env = dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "work" / "target"))
    cmd = ["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "block_hash_missing_115"]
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
            print("mutation %-24s replay fails: %s" % (name, ", ".join(sorted(failed)) or "build"))
    clean = test()
    print("unmutated replay:", "ok" if clean.returncode == 0 else "FAILED")
    return 1 if undetected or clean.returncode else 0


if __name__ == "__main__":
    sys.exit(main())

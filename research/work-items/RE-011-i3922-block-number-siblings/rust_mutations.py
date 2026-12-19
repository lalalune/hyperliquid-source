#!/usr/bin/env python3
"""Rust-side mutation controls for the #115 by-number siblings of the block-at read: each edit must make
block_number_siblings_115 fail.

Run from the repository root. The edited file is restored after each mutation.
"""
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path.cwd()
CRATE = ROOT / "src" / "evm-rpc"
MUTATIONS = [
    ("archive-block-null", "        self.read_block_115(selector)\n",
     "        Ok(self.read_block_115(selector).ok().flatten())\n"),
    ("count-swallows-error", "Ok(match self.backend.archive_block(blk_param)? {",
     "Ok(match self.backend.archive_block(blk_param).ok().flatten() {"),
    ("system-txs-swallow-error", "let Some(blk) = self.backend.archive_block(blk_param)? else",
     "let Some(blk) = self.backend.archive_block(blk_param).ok().flatten() else"),
    ("tx-index-swallows-error", "let block = self.backend.archive_block(blk_param)?;",
     "let block = self.backend.archive_block(blk_param).ok().flatten();"),
    ("read-before-index", "// Both positional parameters are decoded before the handler reads the block.\n",
     "let _ = self.backend.archive_block(blk_param)?;\n"),
]


def test():
    env = dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "work" / "target"))
    cmd = ["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "block_number_siblings_115"]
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

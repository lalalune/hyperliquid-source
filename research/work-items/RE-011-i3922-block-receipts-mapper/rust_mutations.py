#!/usr/bin/env python3
"""Rust-side mutation controls for the eth_getBlockReceipts locator: each edit must fail
receipt_logs_115 (block_receipts_take_the_block_locator_and_position).

Run from the repository root. The edited file is restored after each mutation.
"""
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path.cwd()
CRATE = ROOT / "src" / "evm-rpc"
MUTATIONS = [
    ("stored-receipt-locator", "replies.extend(self.backend.receipt_reply(&located)?);",
     "let _ = &located;\n                    replies.extend(self.backend.receipt_reply(r)?);"),
    ("index-from-stored-receipt", "tx_index: index as u64,\n                        ..r.clone()",
     "tx_index: r.tx_index + 0 * index as u64,\n                        ..r.clone()"),
    ("block-number-from-stored-receipt", "block_number: blk.number,\n                        tx_index: index",
     "block_number: r.block_number,\n                        tx_index: index"),
    ("block-hash-from-stored-receipt", "block_hash: blk.hash,\n                        block_number: blk.number,",
     "block_hash: r.block_hash,\n                        block_number: blk.number,"),
    ("index-from-one", "for (index, hash) in blk.tx_hashes.iter().enumerate() {",
     "for (index, hash) in blk.tx_hashes.iter().enumerate().map(|(i, h)| (i + 1, h)) {"),
]


def test():
    env = dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "work" / "target"))
    cmd = ["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "receipt_logs_115",
           "block_receipts_take_the_block_locator_and_position"]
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
        if run.returncode == 0:
            undetected += 1
            print("mutation %-34s NOT DETECTED" % name)
        else:
            print("mutation %-34s replay fails" % name)
    clean = test()
    print("unmutated replay:", "ok" if clean.returncode == 0 else "FAILED")
    return 1 if undetected or clean.returncode else 0


if __name__ == "__main__":
    sys.exit(main())

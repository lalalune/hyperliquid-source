#!/usr/bin/env python3
"""Rust-side mutation controls for receipt_logs_115: each edit must make the replay fail.

Run from the repository root. The edited file is restored after each mutation.
"""
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path.cwd()
CRATE = ROOT / "src" / "evm-rpc"
MUTATIONS = [
    ("logs-keep-stored-timestamp", "src/handlers.rs", "block_timestamp: Some(block_timestamp),",
     "block_timestamp: log.block_timestamp,"),
    ("logs-keep-stored-removed", "src/handlers.rs", "removed: false,\n                ..log.clone()",
     "removed: log.removed,\n                ..log.clone()"),
    ("log-index-wraps", "src/handlers.rs", "next = next.saturating_add(1);", "next = next.wrapping_add(1);"),
    ("log-index-from-zero", "src/handlers.rs", "let mut next = first_log_index;", "let mut next = 0 & first_log_index;"),
    ("prefix-sums-every-row", "src/handlers.rs", "in rows.iter().take(take) {", "in rows.iter().skip(take.min(0)) {"),
    ("bloom-byte-order-reversed", "src/handlers.rs", "bloom[255 - bit / 8] |=", "bloom[bit / 8] |="),
    ("create-rlp-sender-header", "src/handlers.rs", "(21 + nonce_rlp.len()) as u8, 0x94]", "(21 + nonce_rlp.len()) as u8, 0x95]"),
    ("create-nonce-zero-as-0x00", "src/handlers.rs", "[] => nonce_rlp.push(0x80),", "[] => nonce_rlp.push(0x00),"),
    ("contract-address-for-calls", "src/handlers.rs", "Some(_) => \"null\".to_owned(),",
     "Some(_) => json_quote(&encode_0x_bytes(&create_address(&tx.from, tx.nonce))),"),
    ("gas-used-stored", "src/handlers.rs", "r.cumulative_gas_used.saturating_sub(prior_cumulative)",
     "r.gas_used + 0 * prior_cumulative"),
    ("blob-gas-per-blob-0x10000", "src/handlers.rs", "then_some(blob_count << 17)", "then_some(blob_count << 16)"),
    ("blob-gas-used-dropped", "src/handlers.rs", "{blob_used}{blob_price}", "{blob_price}"),
    ("blob-overflow-bound-2-48", "src/handlers.rs", "(blob_count >> 47 == 0)", "(blob_count >> 48 == 0)"),
]


def test():
    env = dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "work" / "target"))
    cmd = ["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "receipt_logs_115"]
    return subprocess.run(cmd, cwd=CRATE, env=env, capture_output=True, text=True)


def main():
    undetected = 0
    for name, rel, old, new in MUTATIONS:
        path = CRATE / rel
        original = path.read_text()
        assert original.count(old) == 1, name
        path.write_text(original.replace(old, new))
        try:
            run = test()
        finally:
            path.write_text(original)
        failed = [line.strip() for line in run.stdout.splitlines() if line.strip().startswith("test ") and "FAILED" in line]
        if run.returncode == 0:
            undetected += 1
            print("mutation %-28s NOT DETECTED" % name)
        else:
            print("mutation %-28s replay fails: %s" % (name, ", ".join(failed) or "build"))
    clean = test()
    print("unmutated replay:", "ok" if clean.returncode == 0 else "FAILED")
    return 1 if undetected or clean.returncode else 0


if __name__ == "__main__":
    sys.exit(main())

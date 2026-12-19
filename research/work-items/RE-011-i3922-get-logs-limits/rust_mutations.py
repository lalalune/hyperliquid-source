#!/usr/bin/env python3
"""Rust-side mutation controls for get_logs_limits_115: each edit must make the replay fail.

Run from the repository root. The edited file is restored after each mutation.
"""
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path.cwd()
CRATE = ROOT / "src" / "evm-rpc"
MUTATIONS = [
    ("permit-span-above-5", "src/limiter.rs", "span > 4", "span > 5"),
    ("block-range-999", "src/limiter.rs", "MAX_LOG_BLOCK_RANGE: u64 = 1000", "MAX_LOG_BLOCK_RANGE: u64 = 999"),
    ("charge-span-div-4", "src/limiter.rs", "(span / 5).checked_sub(1)", "(span / 4).checked_sub(1)"),
    ("pending-is-latest", "src/handlers.rs",
     'Some(sel) if sel.raw_mode == 4 => Err(block_not_found("pending")),', ""),
    ("reversed-old-message", "src/handlers.rs",
     'return Err(RpcError::invalid_params("invalid block range"));',
     'return Err(RpcError::invalid_params("fromBlock > toBlock"));'),
    ("limit-message-prefix-only", "src/handlers.rs",
     '"{LOG_FILTER_LIMIT_ERROR} {MAX_FILTER_ITEMS}"', '"{LOG_FILTER_LIMIT_ERROR}"'),
    ("permit-error-old-code", "src/handlers.rs",
     "            return Err(RpcError::new(RATE_LIMITED_CODE, RATE_LIMITED_MESSAGE));\n        }\n        let mut out",
     '            return Err(RpcError::server("expensive call rate limit exceeded"));\n        }\n        let mut out'),
    ("unknown-hash-old-error", "src/handlers.rs",
     'block_not_found(&format!("hash {}", encode_0x_bytes(&hash)))',
     'RpcError::invalid_params("unknown block hash")'),
]


def test():
    env = dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "work" / "target"))
    cmd = ["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "get_logs_limits_115"]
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
        if run.returncode == 0:
            undetected += 1
            print("mutation %-28s NOT DETECTED" % name)
        else:
            failed = [line.strip() for line in run.stdout.splitlines() if ": " in line and '"' in line]
            print("mutation %-28s replay fails; first difference: %s" % (name, failed[0] if failed else "build or assertion"))
    clean = test()
    print("unmutated replay:", "ok" if clean.returncode == 0 else "FAILED")
    return 1 if undetected or clean.returncode else 0


if __name__ == "__main__":
    sys.exit(main())

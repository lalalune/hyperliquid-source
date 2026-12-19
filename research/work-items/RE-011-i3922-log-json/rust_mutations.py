#!/usr/bin/env python3
"""Rust-side mutation controls for log_json_115: each edit must make the replay fail.

Run from the repository root. The edited file is restored after each mutation.
"""
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path.cwd()
CRATE = ROOT / "src" / "evm-rpc"
MUTATIONS = [
    ("timestamp-null-not-omitted", "src/handlers.rs", ".unwrap_or_default();\n    let tx_hash",
     '.unwrap_or_else(|| r#","blockTimestamp":null"#.to_owned());\n    let tx_hash'),
    ("tx-hash-none-as-zero-hash", "src/handlers.rs", '.unwrap_or_else(|| "null".to_owned());',
     ".unwrap_or_else(|| json_quote(&encode_0x_bytes(&[0u8; 32])));"),
    ("tx-index-log-index-swapped", "src/handlers.rs", "        log.tx_index,\n        log.log_index,\n        log.removed,",
     "        log.log_index,\n        log.tx_index,\n        log.removed,"),
    ("removed-inverted", "src/handlers.rs", "        log.removed,\n    )", "        !log.removed,\n    )"),
    ("uppercase-block-number", "src/handlers.rs", '"blockNumber":"{:#x}"{timestamp}', '"blockNumber":"{:#X}"{timestamp}'),
    ("scan-keeps-stored-timestamp", "src/handlers.rs", "block_timestamp: Some(header.timestamp)",
     "block_timestamp: log.block_timestamp"),
]


def test():
    env = dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "work" / "target"))
    cmd = ["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "log_json_115"]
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

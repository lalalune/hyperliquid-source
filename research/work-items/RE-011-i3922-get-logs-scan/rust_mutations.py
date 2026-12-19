#!/usr/bin/env python3
"""Rust-side mutation controls for get_logs_scan_115: each edit must make the replay fail.

Run from the repository root. The edited file is restored after each mutation.
"""
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path.cwd()
CRATE = ROOT / "src" / "evm-rpc"
MUTATIONS = [
    ("five-topics-match", "src/handlers.rs", "    log_topics.len() <= 4\n        && ", "    "),
    ("budget-plus-1KiB", "src/handlers.rs", "LOG_RESPONSE_BUDGET: u64 = 0x10_0000;", "LOG_RESPONSE_BUDGET: u64 = 0x10_0400;"),
    ("per-log-255", "src/handlers.rs", ".saturating_add(256)", ".saturating_add(255)"),
    ("per-topic-65", "src/handlers.rs", "saturating_mul(66)", "saturating_mul(65)"),
    ("earliest-ignored", "src/handlers.rs", "let skip = to_earliest || ", "let skip = "),
    ("block-hash-ignored", "src/handlers.rs", "block_hash.is_some_and(|hash| hash != header_hash)", "false"),
    ("missing-block-ignored", "src/handlers.rs", "if stored != end - number + 1 {", "if stored > end - number + 1 {"),
    ("store-order", "src/handlers.rs", "    in_range.sort_by_key(|log| (log.block_number, log.log_index));\n", ""),
    ("budget-error-without-data", "src/handlers.rs", ',"data":{data}}}}}"#', '}}}}"#'),
]


def test():
    env = dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "work" / "target"))
    cmd = ["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "get_logs_scan_115"]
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
            failed = [line.strip() for line in run.stdout.splitlines() if line.strip().startswith('"')]
            print("mutation %-28s replay fails; first difference: %s" % (name, failed[0][:110] if failed else "build or assertion"))
    clean = test()
    print("unmutated replay:", "ok" if clean.returncode == 0 else "FAILED")
    return 1 if undetected or clean.returncode else 0


if __name__ == "__main__":
    sys.exit(main())

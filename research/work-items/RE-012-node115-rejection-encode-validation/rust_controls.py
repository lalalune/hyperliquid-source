#!/usr/bin/env python3
"""RE-012 #3911: Rust corruption controls for the rejection-encoder vector test.

Each control rewrites one line of `encode` in src/net-utils/src/tcp/write.rs, runs
tests/tcp_greeting_write.rs::rejection_encoder_rows_are_the_frame_bodies (which reads vectors.tsv of
this packet) and must make it fail. The unmodified source must pass first. The file is restored after
every control, also on error. Writes rust-controls.log; --check compares the fresh result with the
retained log instead.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CRATE = ROOT / "src" / "net-utils"
SOURCE = CRATE / "src" / "tcp" / "write.rs"
TEST = "rejection_encoder_rows_are_the_frame_bodies"
COMMAND = ["cargo", "test", "--offline", "--features", "async-tcp", "--test", "tcp_greeting_write", TEST]

ERR_ARM = "            Vec::new()\n"
OK_ARM = "            bytes\n"
CONTROLS = [
    # #115 installs Vec::new() (0, 1, 0) on every error tag (0x5861a56..0x5861a65).
    ("error_tag_sent", ERR_ARM, "            vec![error.tag()]\n"),
    # #115 releases the I/O error once (0x5861a9c) before returning.
    ("error_forgotten", ERR_ARM, "            std::mem::forget(error);\n            Vec::new()\n"),
    # #115 moves the whole Vec on tag 8 (0x5861a39..0x5861a47).
    ("ok_truncated_to_one_byte", OK_ARM, "            bytes[..bytes.len().min(1)].to_vec()\n"),
    ("ok_replaced_by_empty", OK_ARM, "            Vec::new()\n"),
]


def run_tests():
    done = subprocess.run(COMMAND, cwd=CRATE, capture_output=True, text=True)
    output = done.stdout + done.stderr
    failed = sorted(set(re.findall(r"^test (\S+) \.\.\. FAILED$", output, re.M)))
    passed = sorted(set(re.findall(r"^test (\S+) \.\.\. ok$", output, re.M)))
    return done.returncode, failed, passed, output


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    original = SOURCE.read_text()
    for _, anchor, _ in CONTROLS:
        if original.count(anchor) != 1:
            raise SystemExit("anchor %r occurs %d times" % (anchor, original.count(anchor)))
    lines = []
    code, failed, passed, output = run_tests()
    if code != 0 or failed or passed != [TEST]:
        sys.stderr.write(output[-4000:])
        raise SystemExit("baseline must pass the vector test")
    lines.append("baseline\tpass\t" + ",".join(passed))
    status = 0
    try:
        for name, anchor, new in CONTROLS:
            SOURCE.write_text(original.replace(anchor, new))
            code, failed, _, output = run_tests()
            if code == 0:
                status = 1
                lines.append("%s\tSURVIVED\t-" % name)
            elif not failed:
                status = 1
                lines.append("%s\tBUILD-ERROR\t-" % name)
                sys.stderr.write(output[-2000:])
            else:
                lines.append("%s\tkilled\t%s" % (name, ",".join(failed)))
            SOURCE.write_text(original)
    finally:
        SOURCE.write_text(original)
    text = "\n".join(lines) + "\n"
    log = HERE / "rust-controls.log"
    if args.check:
        if not log.exists() or log.read_text() != text:
            print("DIFF rust-controls.log")
            status = 1
    else:
        log.write_text(text)
    sys.stdout.write(text)
    print("FAIL" if status else "PASS")
    return status


if __name__ == "__main__":
    sys.exit(main())

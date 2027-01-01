"""Regenerate the verbatim disassembly excerpts for the
RE-001-record-fill-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-record-fill-115/export_excerpts.py

Writes main.txt: the whole FDE window 0x5f6eb50..0x5f6eb96
of the digest-verified node #115 work binary, exactly as objdump
emits it; site.txt: the sole call site 0x5f95d03 in
0x5f95b80..0x5f98c8d, from the caller's record-pointer store
through the gate, the argument setup, the call itself, and the
immediate post-call steps. The excerpts are stored verbatim;
verify.py checks that a fresh run reproduces them byte-for-byte.
"""

import subprocess
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]

WINDOWS = [
    ("main.txt", 0x5F6EB50, 0x5F6EB96),
    ("site.txt", 0x5F95C40, 0x5F95D21),
]


def main():
    names = [name for name, start, stop in WINDOWS]
    if len(set(names)) != len(names):
        raise ValueError("duplicate excerpt name in WINDOWS")
    for name, start, stop in WINDOWS:
        text = subprocess.run(
            ["objdump", "-d", "--start-address=%#x" % start,
             "--stop-address=%#x" % stop, "work/hl-node-115.bin"],
            capture_output=True, text=True, check=True, cwd=ROOT).stdout
        (PACKET / name).write_text(text)
        print("wrote %s (%d bytes)" % (name, len(text)))


if __name__ == "__main__":
    sys.exit(main())

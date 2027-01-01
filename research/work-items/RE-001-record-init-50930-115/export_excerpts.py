"""Regenerate the verbatim disassembly excerpt for the
RE-001-record-init-50930-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-record-init-50930-115/export_excerpts.py

Writes main.txt (0x5d50930..0x5d509bc), the whole routine body.
The excerpt is stored verbatim; verify.py checks that a fresh run
reproduces it byte-for-byte. Instruction-level detail lives only in
this excerpt text, not in records.json.
"""

import subprocess
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]

WINDOWS = [
    ("main.txt", 0x5D50930, 0x5D509BC),
]


def main():
    for name, start, stop in WINDOWS:
        if stop <= start:
            raise ValueError("empty/reversed window %s: %#x..%#x" % (name, start, stop))
        text = subprocess.run(
            ["objdump", "-d", "--start-address=%#x" % start,
             "--stop-address=%#x" % stop, "work/hl-node-115.bin"],
            capture_output=True, text=True, check=True, cwd=ROOT).stdout
        (PACKET / name).write_text(text)
        print("wrote %s (%d bytes)" % (name, len(text)))


if __name__ == "__main__":
    sys.exit(main())

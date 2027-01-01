"""Regenerate the verbatim disassembly excerpt for the
RE-001-record-teardown-509c0-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-record-teardown-509c0-115/export_excerpts.py

Writes main.txt (0x5d509c0..0x5d50a06), the whole routine body.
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
    ("main.txt", 0x5D509C0, 0x5D50A06),
]


def main():
    for name, start, stop in WINDOWS:
        text = subprocess.run(
            ["objdump", "-d", "--start-address=%#x" % start,
             "--stop-address=%#x" % stop, "work/hl-node-115.bin"],
            capture_output=True, text=True, check=True, cwd=ROOT).stdout
        if "%x" % start not in text:
            raise ValueError("excerpt %s does not contain routine start %#x" % (name, start))
        (PACKET / name).write_text(text)
        print("wrote %s (%d bytes)" % (name, len(text)))


if __name__ == "__main__":
    sys.exit(main())

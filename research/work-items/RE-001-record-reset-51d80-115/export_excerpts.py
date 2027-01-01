"""Regenerate the verbatim disassembly excerpt for the
RE-001-record-reset-51d80-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-record-reset-51d80-115/export_excerpts.py

Writes main.txt (0x5d51d80..0x5d51e6e), the whole routine body.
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
    ("main.txt", 0x5D51D80, 0x5D51E6E),
]


def main():
    for name, start, stop in WINDOWS:
        if Path(name).name != name:
            raise ValueError("excerpt name must be a plain file name: %r" % name)
        text = subprocess.run(
            ["objdump", "-d", "--start-address=%#x" % start,
             "--stop-address=%#x" % stop, "work/hl-node-115.bin"],
            capture_output=True, text=True, check=True, cwd=ROOT).stdout
        (PACKET / name).write_text(text)
        print("wrote %s (%d bytes)" % (name, len(text)))


if __name__ == "__main__":
    sys.exit(main())

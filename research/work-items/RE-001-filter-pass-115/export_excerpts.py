#!/usr/bin/env python3
"""Export the verbatim objdump excerpt for the filter pass packet.

Run from the clone root: python3 research/work-items/\\
RE-001-filter-pass-115/export_excerpts.py

Writes excerpts/pass.txt (0x5f6d700..0x5f6da47) by invoking objdump
with the fixed relative binary path work/hl-node-115.bin, so
regeneration from the clone root is byte-for-byte reproducible.
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
WINDOWS = {
    "pass.txt": (0x5F6D700, 0x5F6DA47),
}


def main():
    outdir = os.path.join(HERE, "excerpts")
    outputs = []
    for name, (start, stop) in WINDOWS.items():
        proc = subprocess.run(
            ["objdump", "-d",
             "--start-address=%#x" % start, "--stop-address=%#x" % stop,
             "work/hl-node-115.bin"],
            capture_output=True, text=True, check=True)
        outputs.append((name, proc.stdout))
    os.makedirs(outdir, exist_ok=True)
    for name, text in outputs:
        with open(os.path.join(outdir, name), "w") as f:
            f.write(text)
        print("wrote", name)


if __name__ == "__main__":
    sys.exit(main())

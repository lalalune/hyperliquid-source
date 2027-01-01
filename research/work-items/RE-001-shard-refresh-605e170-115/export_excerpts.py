#!/usr/bin/env python3
"""Regenerate main.txt and frames.txt for the node #115 shard
refresh routine 0x605e170.

Commands recorded in README.md:
  objdump -d --start-address=0x605e170 --stop-address=0x605e20d \\
      work/hl-node-115.bin
  readelf --debug-dump=frames-interp work/hl-node-115.bin
"""
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
BIN = ROOT / "work/hl-node-115.bin"
HERE = Path(__file__).parent

MAIN_START, MAIN_END = 0x605E170, 0x605E20D
# Routine FDE plus the FDEs of its two callees: the CPUID selector
# and the per-thread seed-word getter.
FDE_STARTS = (0x605E170, 0x60D5CD0, 0x61C4080)


def excerpt(start, end):
    text = subprocess.run(
        ["objdump", "-d", f"--start-address={hex(start)}",
         f"--stop-address={hex(end)}", str(BIN)],
        capture_output=True, text=True, check=True).stdout
    # Normalize the objdump header to the bare binary name so the
    # committed excerpt carries no machine-specific home-directory
    # path; verify.py applies the same normalization before comparing.
    return text.replace(str(BIN), BIN.name)


def main():
    main_text = excerpt(MAIN_START, MAIN_END)
    frames = subprocess.run(
        ["readelf", "--debug-dump=frames-interp", str(BIN)],
        capture_output=True, text=True, check=True).stdout
    lines = []
    for line in frames.splitlines():
        m = re.search(r"pc=([0-9a-f]+)\.\.([0-9a-f]+)", line)
        if m and "FDE cie=" in line and int(m.group(1), 16) in FDE_STARTS:
            lines.append(line)
    if len(lines) != len(FDE_STARTS):
        raise ValueError("FDE start not found: %d of %d" % (len(lines), len(FDE_STARTS)))
    (HERE / "frames.txt").write_text("\n".join(lines) + "\n")
    (HERE / "main.txt").write_text(main_text)
    print(f"wrote main.txt ({len(main_text.splitlines())} lines)")
    print(f"wrote frames.txt ({len(lines)} lines)")


if __name__ == "__main__":
    main()

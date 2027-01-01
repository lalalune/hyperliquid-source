"""Reproduce the reference census for the
RE-001-flag-variant-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-flag-variant-115/census.py

Method:
  * Stream the whole-binary disassembly through objdump and keep
    only direct calls and tail jumps whose displayed target is the
    flag-variant leaf (0x5f6b740). No full dump is stored.
  * Scan the raw binary for an 8-byte little-endian qword equal to
    the leaf address.
  * Parse `readelf -r` output for RELATIVE records mentioning the
    leaf address.

Expected result for the digest-verified node #115 work binary:
leaf 0x5f6b740: exactly 1 direct call (0x5df5bff), exactly 0
tail jumps, 0 stored qwords, 0 RELATIVE addends.
"""

import re
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
BINARY = ROOT / "work" / "hl-node-115.bin"
TARGET = 0x5F6B740


def main():
    proc = subprocess.Popen(
        ["objdump", "-d", str(BINARY)],
        stdout=subprocess.PIPE, text=True)
    found = {"call": set(), "jmp": set()}
    pattern = re.compile(
        r"\s*([0-9a-f]+):\s+[0-9a-f ]+\t(call|jmp)\s+(5f6b740)\b")
    for line in proc.stdout:
        match = pattern.match(line)
        if match:
            found[match.group(2)].add(int(match.group(1), 16))
    proc.wait()
    if proc.returncode != 0:
        raise AssertionError("objdump failed")
    data = BINARY.read_bytes()
    relocations = subprocess.run(
        ["readelf", "-r", str(BINARY)],
        capture_output=True, text=True, check=True).stdout
    needle = struct.pack("<Q", TARGET)
    qwords, index = [], 0
    while True:
        hit = data.find(needle, index)
        if hit < 0:
            break
        qwords.append(hit)
        index = hit + 1
    relative = [line for line in relocations.splitlines()
                if ("%x" % TARGET) in line and "RELATIVE" in line]
    if len(found["call"]) != 1 or found["jmp"] or qwords or relative:
        raise AssertionError("unexpected census counts: call=%s jmp=%s qwords=%d relative=%d"
                             % (sorted(found["call"]), sorted(found["jmp"]), len(qwords), len(relative)))
    print("leaf %#x: direct calls: %s"
          % (TARGET, [hex(c) for c in sorted(found["call"])]))
    print("leaf %#x: tail jumps: %s"
          % (TARGET, [hex(c) for c in sorted(found["jmp"])]))
    print("leaf %#x: stored qwords: %s"
          % (TARGET, [hex(q) for q in qwords]))
    print("leaf %#x: RELATIVE addends: %d" % (TARGET, len(relative)))
    return 0


if __name__ == "__main__":
    sys.exit(main())

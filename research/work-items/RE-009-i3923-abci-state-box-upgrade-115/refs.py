#!/usr/bin/env python3
"""List the R_X86_64_RELATIVE slots whose addend is a window start, and the rip-relative call/jmp/mov sites in .text
that read each slot (static scan of node 115; uses readelf from binutils)."""
import json
import struct
import subprocess
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
import verify  # noqa: E402


def main():
    t = verify.Target()
    starts = [int(a, 16) for s in json.loads((PACKET / "specs.json").read_text()) for a in s["starts"]]
    out = subprocess.run(["readelf", "-rW", str(verify.ROOT / verify.TARGET)], capture_output=True, text=True).stdout
    slots = {}
    for line in out.splitlines():
        p = line.split()
        if len(p) >= 4 and p[2] == "R_X86_64_RELATIVE" and int(p[3], 16) in starts:
            slots[int(p[0], 16)] = int(p[3], 16)
    text = next(s for s in t.secs if s["name"] == ".text")
    base, data = text["address"], t.data[text["offset"] : text["offset"] + text["size"]]
    for slot, fn in sorted(slots.items()):
        print("%#x: slot %#x in %s" % (fn, slot, t.at(slot, 1)[0]))
        for op, name in ((b"\xff\x15", "call"), (b"\xff\x25", "jmp"), (b"\x48\x8b\x05", "mov")):
            i = data.find(op)
            while i != -1:
                at = base + i + len(op)
                if at + 4 + struct.unpack_from("<i", data, i + len(op))[0] == slot:
                    owner = max(s for s in t.fde if s <= base + i)
                    print("  %s through the slot at %#x in %#x (%d B)" % (name, base + i, owner, t.fde[owner] - owner))
                i = data.find(op, i + 1)


if __name__ == "__main__":
    main()

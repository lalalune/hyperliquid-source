#!/usr/bin/env python3
"""List the direct call (e8) and jump (e9) sites in node 115 .text that reach each window,
and the callers of those callers, with the enclosing FDE of each site."""
import bisect
import json
import struct
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
import verify  # noqa: E402


def main():
    t = verify.Target()
    text = next(s for s in t.secs if s["name"] == ".text")
    base, data = text["address"], t.data[text["offset"] : text["offset"] + text["size"]]
    starts = sorted(t.fde)
    refs = {}
    for op in (0xE8, 0xE9):
        i = data.find(bytes([op]))
        while i != -1 and i + 5 <= len(data):
            dest = base + i + 5 + struct.unpack_from("<i", data, i + 1)[0]
            if dest in t.fde:
                refs.setdefault(dest, []).append(("call" if op == 0xE8 else "jmp", base + i))
            i = data.find(bytes([op]), i + 1)

    def owner(va):
        k = bisect.bisect_right(starts, va) - 1
        return starts[k] if k >= 0 and va < t.fde[starts[k]] else None

    def sites(va):
        return [(kind, at, owner(at)) for kind, at in refs.get(va, []) if owner(at) is not None]

    for spec in json.loads((PACKET / "specs.json").read_text()):
        for text_va in spec["starts"]:
            va = int(text_va, 16)
            for kind, at, fn in sites(va):
                up = ", ".join("%s %#x in %#x" % (k2, a2, f2) for k2, a2, f2 in sites(fn))
                print("%#x <- %s %#x in %#x (%d B) <- %s" % (va, kind, at, fn, t.fde[fn] - fn, up or "none"))


if __name__ == "__main__":
    main()

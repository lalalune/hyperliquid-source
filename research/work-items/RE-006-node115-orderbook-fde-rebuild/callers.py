#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""List complete .text FDEs that have no registered window (no registry window, not in this packet)
and directly call (E8 rel32) a window of this packet. Scope-extension evidence for candidates.json.

Usage from the repo root:
    python3 research/work-items/RE-006-node115-orderbook-fde-rebuild/callers.py
Prints one line per caller FDE, smallest first: start, size, called packet windows.
A raw E8 byte scan can also hit bytes inside other instructions; listed callers are confirmed by
disassembly in offline.log before they are added to the scope.
"""
import bisect
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import census  # noqa: E402

E8 = bytes([0xE8])


def main():
    data, text, fde_end = census.load_target()
    occ = census.occupied_intervals()
    wins = json.loads((HERE / "windows.json").read_text())["windows"]
    own = {w["start"] for w in wins}
    own_iv = sorted((w["start"], w["end"]) for w in wins)
    starts = sorted(fde_end)
    base, off, size = text["address"], text["offset"], text["size"]
    body = data[off:off + size]
    found = {}
    i = body.find(E8)
    while i != -1 and i + 5 <= size:
        dst = base + i + 5 + int.from_bytes(body[i + 1:i + 5], "little", signed=True)
        if dst in own:
            src = base + i
            k = bisect.bisect_right(starts, src) - 1
            if k >= 0 and fde_end[starts[k]] > src:
                s = starts[k]
                mine = any(a <= s < b for a, b in own_iv)
                if not mine and not census.overlaps(occ, s, fde_end[s]):
                    found.setdefault(s, set()).add(dst)
        i = body.find(E8, i + 1)
    for s in sorted(found, key=lambda a: (fde_end[a] - a, a)):
        print("%#x %d %s" % (s, fde_end[s] - s, " ".join("%#x" % d for d in sorted(found[s]))))


if __name__ == "__main__":
    main()

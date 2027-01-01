#!/usr/bin/env python3
"""Count direct call/jmp (e8/e9 rel32) sites to each destination VA in node 115 .text, grouped by FDE.

Usage (repository root): python3 research/work-items/RE-001-i3925-vaults-deposit-output-drop/callers.py VA...
Byte scan: a 0xe8/0xe9 byte whose rel32 lands exactly on a destination counts as a site (observation only).
Each caller FDE is looked up in the window registry by start address (component, or unregistered).
"""
import bisect
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import fde_extents as f  # noqa: E402
import vaults_registry_i3925 as vreg  # noqa: E402

TEXT_FILE_LO, TEXT_FILE_HI, VA_DELTA = 0x1418300, 0x1418300 + 0x4FD7700, 0x1000  # readelf -S: .text


def main():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    fdes = sorted((r["start"], r["end"]) for r in f.fde_extents(data)[1])
    starts = [a for a, b in fdes]
    want = dict((int(x, 16), []) for x in sys.argv[1:])
    for m in re.finditer(rb"[\xe8\xe9]", data[TEXT_FILE_LO:TEXT_FILE_HI]):
        i = m.start() + TEXT_FILE_LO
        dest = i + VA_DELTA + 5 + struct.unpack_from("<i", data, i + 1)[0]
        if dest in want:
            va = i + VA_DELTA
            k = bisect.bisect_right(starts, va) - 1
            want[dest].append(hex(fdes[k][0]) if k >= 0 and fdes[k][1] > va else "?")
    reg = [(int(w["start"]) if isinstance(w["start"], int) else int(w["start"], 16), w.get("component"))
           for w in vreg.load()["windows"]]
    owner = {}
    for s, c in reg:
        if s in owner:
            raise ValueError('duplicate registry window start: %#x' % s)
        owner[s] = c
    for dest, sites in want.items():
        fs = sorted(set(sites))
        comps = sorted(set(str(owner.get(int(x, 16), "unregistered")) for x in fs if x != "?"))
        print(hex(dest), "sites", len(sites), "caller FDEs", len(fs), fs[:6], "caller components", comps)


if __name__ == "__main__":
    main()

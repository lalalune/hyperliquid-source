#!/usr/bin/env python3
"""Controls for the ArchiveIndex clone match. Static comparison of build objects only. MIT.

Usage: controls.py DEPS   (the directory build.sh prints)

1. The same build's ArchiveIndex::clone body against the sibling 0x232e7d0 (the readers projection with
   the three tables at 0x20/0x118/0x210 of the route block): same instruction sequence, other field
   offsets, so it must not match.
2. The same build's projection::readers body against 0x232e7d0 (already registered by
   RE-009-i3910-storage-relocations-wave2): checks that this build setup reproduces that sibling.
3. ArchiveIndex::clone against 0x232ae70 (the packet record).
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import match as M
from elf_index import sections

CASES = [
    ("clone-vs-0x232e7d0", "ArchiveIndex$u20$as$u20$core..clone..Clone$GT$5clone", 0x232E7D0, 0x232E9E9),
    ("readers-vs-0x232e7d0", "projection7readers17h", 0x232E7D0, 0x232E9E9),
    ("clone-vs-0x232ae70", "ArchiveIndex$u20$as$u20$core..clone..Clone$GT$5clone", 0x232AE70, 0x232B06B),
]


def main():
    deps = sys.argv[1]
    data = open(M.TARGET, "rb").read()
    text = next(s for s in sections(data) if s["name"] == ".text")
    M.FUNCS = [(n, p, a, b) for n, p, a, b in CASES]
    objs = list(M.objects(deps))
    for name, pat, start, end in CASES:
        tgt = data[text["offset"] + start - text["address"]:text["offset"] + end - text["address"]]
        cands = [o for o in objs if pat in o[0]]
        hits = [o for o in cands if M.unmasked_equal(o[1], tgt, o[2])]
        print("control %s: target %d B, rebuilt sizes %s, match %s" % (name, len(tgt), [len(o[1]) for o in cands], bool(hits)))


if __name__ == "__main__":
    main()

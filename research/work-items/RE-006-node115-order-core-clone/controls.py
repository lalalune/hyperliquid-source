#!/usr/bin/env python3
"""Control for the resting-order core clone match. Static comparison of build objects only. MIT.

Usage: controls.py DEPS NAME   (DEPS: the directory build.sh prints)

Reports whether the OrderCore::clone body of the build in DEPS matches 0x2455120 outside relocation fields.
Run once on the default build (Head = A(u64) | B(&u64)) and once on the int-head control build
(Head = A(u64) | B(u64)): with integer payloads in both variants LLVM copies the 16-byte head with one movups
instead of two GPR qwords, so the control must not match.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import match as M
from elf_index import sections


def main():
    deps, name = sys.argv[1], sys.argv[2]
    data = open(M.TARGET, "rb").read()
    text = next(s for s in sections(data) if s["name"] == ".text")
    _, pat, start, end = M.FUNCS[0]
    tgt = data[text["offset"] + start - text["address"]:text["offset"] + end - text["address"]]
    cands = [o for o in M.objects(deps) if pat in o[0]]
    hits = [o for o in cands if M.unmasked_equal(o[1], tgt, o[2])]
    print("control %s: target %d B, rebuilt sizes %s, match %s" % (name, len(tgt), [len(o[1]) for o in cands], bool(hits)))
    return 0


if __name__ == "__main__":
    sys.exit(main())

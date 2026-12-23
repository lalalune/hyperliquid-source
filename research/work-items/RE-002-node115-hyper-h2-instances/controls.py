#!/usr/bin/env python3
"""Negative controls that need the rebuilt objects: controls.py BUILD_DIR...

For every committed window with a switch jump table, or with compiler-private data, change one
byte of the target at the decoded address and require the matcher to refuse that window. The
unchanged target must still be accepted, so a refusal is caused by the changed byte.
"""
import collections
import glob
import json
import sys
from pathlib import Path

import census

m = census.match
HERE = Path(__file__).resolve().parent


class Patched:
    """Target reader with one changed byte."""

    def __init__(self, target, at):
        self.t, self.at = target, at

    def __getattr__(self, name):
        return getattr(self.t, name)

    def read(self, va, size):
        got = self.t.read(va, size)
        if got is None or not va <= self.at < va + size:
            return got
        got = bytearray(got)
        got[self.at - va] ^= 1
        return bytes(got)


def statuses(t, objects, o, sec, start):
    body = o.body(sec)
    stops = [i.address + i.size for i in m.DISASM.disasm(body, 0)]
    f = m.Follow(t, objects)
    return [f.field(o, body, start, r, stops)[2].split(":")[0] for r in o.rels(sec)]


def main():
    doc = json.loads((HERE / "census.json").read_text())
    want = collections.defaultdict(list)
    for r in doc["records"]:
        want[r["object"].split("/")[0]].append(r)
    t, count = m.Target(), collections.Counter()
    for d in map(Path, sys.argv[1:]):
        if d.name not in want:
            continue
        objects = [m.Object(p) for p in sorted(glob.glob(str(d) + "/*.rcgu.o")) if open(p, "rb").read(4) == b"\x7fELF"]
        for r in want[d.name]:
            o = next(x for x in objects if x.name == r["object"].split("/")[1])
            sec = next(i for i, n in o.funcs.items() if sorted(n)[0].split(".llvm.")[0] == r["source_symbol"] and m.sha(o.body(i)) == r["source_body_sha256"])
            got = statuses(t, objects, o, sec, r["start"])
            assert got == [x[2].split(":")[0] for x in r["references"]], hex(r["start"])
            count["window accepted unchanged"] += 1
            for kind in ("jump-table-equal", "data-equal"):
                k = next((i for i, s in enumerate(got) if s == kind), None)
                if k is None:
                    continue
                off, reloc, add, _ = o.rels(sec)[k]
                at = int(r["references"][k][1], 16)
                if reloc not in m.GOT:  # the first compared byte, not the symbol start
                    at += add + next(i.address + i.size for i in m.DISASM.disasm(o.body(sec), 0)
                                     if i.address + i.size > off) - off
                if at in t.relative or at in t.symbolic:
                    at += 8  # a pointer slot is compared through .rela.dyn, so change the word after it
                bad = statuses(Patched(t, at), objects, o, sec, r["start"])
                assert bad[k] == "data-differs", (hex(r["start"]), kind, bad[k])
                count[kind + " byte changed, refused"] += 1
    assert count["window accepted unchanged"] == doc["window_count"], count
    for k, v in sorted(count.items()):
        print(k, v)


if __name__ == "__main__":
    main()

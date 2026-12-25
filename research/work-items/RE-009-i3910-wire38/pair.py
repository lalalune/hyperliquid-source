"""Exclude both bodies and adjacent unwind gaps before inferring destinations."""
from collections import defaultdict
from pathlib import Path
import struct
import sys

WI = Path("research/work-items")
sys.path.insert(0, str(WI/"RE-009-i3910-bytes36"))
from sealed import (Cs, CS_ARCH_X86, CS_MODE_64, Four, SHA, compare, neighbors, only,
                    previous_size, require, sections, sha, witness, word)

A, B = 0x176cc20, 0x432b940
N = {A: 605, B: 585}
ROLES = {A: "from_wire", B: "ommers"}


class Pair(Four):
    def __init__(self, fill):
        self.data = Path("artifacts/node/115/hl-node").read_bytes()
        require(sha(self.data) == SHA ==
                "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "target digest")
        self.sealed = False
        self.sections = [s for s in sections(self.data) if s["flags"] & 2 and s["type"] != 8]
        sec = {s["name"]: s for s in self.sections}
        self.decoder = Cs(CS_ARCH_X86, CS_MODE_64)
        self.decoder.detail = True
        self.proof = {}
        self.lengths = defaultdict(list)
        self.fdes = {}
        self.index = set()
        hdr = sec[".eh_frame_hdr"]["address"]
        count = word(self.read(hdr, 12), 8)
        require(12+8*count == sec[".eh_frame_hdr"]["size"], "index size")
        skip = None
        holes = {}
        for i in range(count):
            pc = hdr+12+i*8
            if skip in N:
                holes[skip] = pc
                skip = None
                continue
            a, f = (hdr+x for x in struct.unpack("<ii", self.read(pc, 8)))
            require(a not in N and a not in self.fdes, "hidden index")
            raw = self.read(f, 16)
            n = word(raw, 12)
            require(n > 0 and f+8+word(raw, 8) == a, "outside frame")
            self.index.add((a, f))
            self.fdes[a] = dict(fde=f, start=a, end=a+n)
            self.lengths[n].append(a)
            skip = (a+n+15) & ~15
        idx = sorted((f, a) for a, f in self.index)
        self.plans = {}
        self.spans = dict(N)
        for h in N:
            lo, left, p, hi, right = only(
                (lo, left, p, hi, right) for (lo, left), (hi, right) in zip(idx, idx[1:])
                if left < h < right for p in [lo+4+word(self.read(lo, 4))] if p < hi)
            cie, base = neighbors(self, lo)
            c2, end = neighbors(self, hi)
            start = base+previous_size(self.read(base, 4))
            require(cie == c2 and start < end and not start % 4, "frame context")
            self.spans[holes[h]] = 8
            self.spans[p] = hi-p
            self.spans[start] = end-start
            self.plans[h] = dict(cie=cie, neighbors=[lo, left, hi, right, base, end],
                                 fde=p, lsda=start, index=holes[h], hdr=hdr)
        self.saved = {}
        masked = bytearray(self.data)
        require(len(self.spans) == 8, "eight nonempty spans")
        for va, n in self.spans.items():
            s = self.section(va)
            off = s["offset"]+va-s["address"]
            self.saved[off] = masked[off:off+n]
            masked[off:off+n] = bytes([fill])*n
        self.data = bytes(masked)
        self.sealed = True
        for va, n in self.spans.items():
            for start in (va, va+n-1):
                try:
                    self.read(start, 1)
                except ValueError as exc:
                    require(str(exc) == "withheld", "wrong exclusion")
                else:
                    raise ValueError("unguarded read")
        rela = sec[".rela.dyn"]
        self.relative = {a: off for a, k, off in
                         struct.iter_unpack("<QQq", self.read(rela["address"], rela["size"])) if k == 8}


def rels(o):
    return [dict(offset=x, width=4, kind=k, addend=add) for x, _, k, add in o["fields"]]


def places(t, a):
    return {off: dest for off, (_, dest) in t.external(a).items()}

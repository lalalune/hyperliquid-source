"""Owner evidence for nine windows that were registered as constants (issue 3909).

Static only: node 115 is read as data and never executed.

  python3 owners.py            recompute and compare with records.json
  python3 owners.py --write    rewrite records.json
"""
import bisect
import hashlib
import json
import struct
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NAMES = ["Spot", "Mark", "ExternalPerp"]
POOLS = (0x642D150, 0x6479BE0, 0x64A7C68)
VISITORS = (0x22E20D0, 0x3D47CB0, 0x535BEE0)
ORACLE_DISPLAY = 0x3D66320
ORACLE_ROWS = 0x3DB4E40
PRICE_KEYS = (0x25D67B0, 0x3671210, 0x50BC2B0)  # MessagePack Serialize of ReferenceOracleKey
KIND_SERIALIZERS = (0x22E3810, 0x3D4D420, 0x5361090)
BASE_HELPERS = (0x15474D0, 0x154AA00, 0x1568D80)


class Node:
    def __init__(self):
        self.d = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        if hashlib.sha256(self.d).hexdigest() != SHA256:
            sys.exit("node 115 digest mismatch")
        self.secs = [s for s in sections(self.d) if s["address"]]
        self.text = next(s for s in self.secs if s["name"] == ".text")
        self.fdes = sorted({(f["start"], f["end"]) for f in fde_extents(self.d)[1]})
        self.starts = [f[0] for f in self.fdes]
        self.rel = {}
        for s in sections(self.d):
            if s["name"] == ".rela.dyn":
                for o in range(s["offset"], s["offset"] + s["size"], 24):
                    slot, info, add = struct.unpack_from("<QQq", self.d, o)
                    if info & 0xFFFFFFFF == 8:
                        self.rel[slot] = add
        self.md = Cs(CS_ARCH_X86, CS_MODE_64)
        self.md.detail = True
        self.cache = {}

    def off(self, va):
        for s in self.secs:
            if s["name"] not in (".bss", ".tbss") and s["address"] <= va < s["address"] + s["size"]:
                return va - s["address"] + s["offset"]
        return None

    def string(self, slot):
        """(text) of a relocated (pointer, length) pair, else None."""
        p = self.rel.get(slot)
        o, so = (self.off(p) if p else None), self.off(slot)
        if o is None or so is None:
            return None
        n = struct.unpack_from("<Q", self.d, so + 8)[0]
        if not 0 < n < 200:
            return None
        try:
            return self.d[o:o + n].decode("ascii")
        except UnicodeDecodeError:
            return None

    def fde(self, va):
        i = bisect.bisect_right(self.starts, va) - 1
        f = self.fdes[i]
        return f if f[0] <= va < f[1] else None

    def scan(self, start):
        """Capstone operands of one FDE: (rip targets, direct branch targets)."""
        if start not in self.cache:
            s, e = self.fde(start)
            rip, branch = [], []
            for i in self.md.disasm(self.d[self.off(s):self.off(e)], s):
                for op in i.operands:
                    if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                        rip.append(i.address + i.size + op.mem.disp)
                if i.mnemonic in ("call", "jmp") and i.operands[0].type == X86_OP_IMM:
                    branch.append(i.operands[0].imm)
            self.cache[start] = (rip, branch)
        return self.cache[start]

    def written_names(self, start):
        """Which of NAMES one FDE stores as immediate operands (MessagePack writers hold short names inline)."""
        s, e = self.fde(start)
        text = b""
        for i in self.md.disasm(self.d[self.off(s):self.off(e)], s):
            if i.mnemonic in ("mov", "movabs") and i.imm_size >= 4:
                text += (i.operands[1].imm & (1 << 8 * i.imm_size) - 1).to_bytes(i.imm_size, "little")
        return sorted(x for x in NAMES if x.encode() in text)

    def paths(self, start):
        """First-party source paths of the panic Locations one FDE references."""
        out = set()
        for t in self.scan(start)[0]:
            p = self.string(t)
            if p and p.endswith(".rs") and not p.startswith(("/", "library/")):
                out.add(p)
        return sorted(out)

    def neighbour(self, start, step):
        k = self.starts.index(start) + step
        n = 1
        while not self.paths(self.starts[k]):
            k += step
            n += 1
        return {"fde": hex(self.starts[k]), "fdes_away": n, "paths": self.paths(self.starts[k])}

    def cells(self, target):
        return sorted(k for k, v in self.rel.items() if v == target)

    def section(self, va):
        return next(s["name"] for s in self.secs if s["address"] <= va < s["address"] + s["size"])

    def referrers(self, target):
        """FDEs with a capstone-confirmed rip operand or direct branch on target, or on a relocated cell holding it."""
        import numpy as np
        if not hasattr(self, "at"):
            t = self.text
            b = np.frombuffer(self.d, dtype="u1", count=t["size"], offset=t["offset"]).astype("u4")
            v = (b[:-3] | b[1:-2] << 8 | b[2:-1] << 16 | b[3:] << 24).astype("i4").astype("i8")
            self.dest = np.arange(len(v), dtype="i8") + t["address"] + 4 + v
        wanted = {target} | set(self.cells(target))
        out = set()
        for w in wanted:
            for tail in (0, 1, 2, 4):
                for p in np.nonzero(self.dest == w - tail)[0].tolist():
                    f = self.fde(p + self.text["address"])
                    if f and f[0] not in out:
                        rip, branch = self.scan(f[0])
                        if w in rip or w in branch:
                            out.add(f[0])
        return sorted(out)


def compute(n):
    out = {"target_sha256": SHA256}
    pools = []
    for pool in POOLS:
        pools.append({"pool": hex(pool), "names": [n.string(pool + 16 * i) for i in range(3)],
                      "referenced_by": [hex(a) for a in n.referrers(pool)]})
    d = []
    for t in n.scan(ORACLE_DISPLAY)[0]:
        for name in NAMES:
            o = n.off(t)
            if n.d[o:o + len(name)] == name.encode() and name not in d:
                d.append(name)
    out["oracle_kind"] = {
        "visitors": [hex(a) for a in VISITORS], "name_pools": pools,
        "display": hex(ORACLE_DISPLAY), "display_names": sorted(d),
        "source_paths_of_row_collector": {hex(ORACLE_ROWS): n.paths(ORACLE_ROWS)},
        "visitor_paths_into_global_constants": sorted({p for a in VISITORS for p in n.paths(a)}),
    }
    out["price_key"] = [
        {"start": hex(a), "kind_serializer": hex(k), "called_directly": k in n.scan(a)[1], "names_written_by_kind_serializer": n.written_names(k),
         "referrers_of_kind_serializer": [hex(x) for x in n.referrers(k)], "paths": n.paths(a)}
        for a, k in zip(PRICE_KEYS, KIND_SERIALIZERS)]
    rows = []
    for a in BASE_HELPERS:
        rows.append({"start": hex(a), "pointer_cells": {hex(c): n.section(c) for c in n.cells(a)},
                     "before": n.neighbour(a, -1), "after": n.neighbour(a, 1),
                     "callers": [{"fde": hex(c), "paths": n.paths(c)} for c in n.referrers(a)]})
    out["base_helpers"] = rows
    return out


def main():
    blob = json.dumps(compute(Node()), indent=1, sort_keys=True) + "\n"
    if "--write" in sys.argv:
        (HERE / "records.json").write_text(blob)
    elif (HERE / "records.json").read_text() != blob:
        sys.exit("records.json mismatch")
    print(blob, end="")


if __name__ == "__main__":
    main()

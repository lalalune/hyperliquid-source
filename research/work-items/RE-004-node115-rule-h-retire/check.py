#!/usr/bin/env python3
"""RE-004: independent rule (h) check of the assets twins that RE-001-node115-rule-h-cgu-copy-split marks
different or ambiguous.

For each twin window and its reference window (ids from split.json, extents from the registry, or from
retired.json once the windows are retired), decode both node #115 bodies with capstone. Every PC-relative
operand (rel32 call/jmp/jcc and RIP-relative memory) is resolved to its destination VA in each body.
A site is equal when both destinations are equal or are the same offset inside their own window.
Otherwise the two destinations are compared with depth DEPTH:
  code: both are .text FDE starts with equal lengths, their bodies are equal after zeroing rel32
        immediates and RIP displacements, and (while depth > 0) every site of the two callees compares
        equal at depth - 1; then code-copy, else code-different
  data: the 8 words at both destinations with .rela.dyn applied (RELATIVE -> addend, 64/GLOB_DAT ->
        symbol). Equal words are equal. A differing word followed by an equal length word below 4096
        (&str / &[u8]) is a copy when the bytes at both pointers are equal over that length. A differing
        word that points to code is a copy when the two functions compare as code above at depth - 1.
        Anything else is data-different.
DEPTH is 2: a callee or vtable function counts as a copy only when its own literals and callees match
too (one level further down).
Usage: check.py [--json OUT]
"""
import importlib.util
import json
import struct
import sys
from pathlib import Path

import capstone
from capstone import x86

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in (HERE, *HERE.parents) if (p / "tools/byte_progress.py").is_file())
sys.path.insert(0, str(ROOT / "tools"))
spec = importlib.util.spec_from_file_location("re004_nc_census", ROOT / "research/work-items/RE-004-node115-perp-notional-cap/census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
SPLIT = ROOT / "research/work-items/RE-001-node115-rule-h-cgu-copy-split/split.json"
DEPTH = 2
VERDICTS = ("different", "ambiguous")


def extents():
    from byte_progress import load_registry
    ext = {}
    for w in load_registry(ROOT)["windows"]:
        if w.get("target") == "node115":
            ext[w["id"]] = (w["start"], w["end"])
    ret = HERE / "retired.json"
    if ret.is_file():
        for r in json.loads(ret.read_text())["retired"]:
            ext.setdefault(r["id"], (r["start"], r["end"]))
    return ext


def mapper(data):
    secs = [s for s in census.sections(data) if s["address"] and s["size"]]

    def rd(va, n):
        for s in secs:
            if s["address"] <= va < s["address"] + s["size"]:
                if s.get("type") == 8:
                    return None
                o = s["offset"] + va - s["address"]
                return data[o:o + n]
        return None

    def name(va):
        for s in secs:
            if s["address"] <= va < s["address"] + s["size"]:
                return s["name"]
        return "?"
    return rd, name


def dynrel(data):
    s = next(x for x in census.sections(data) if x["name"] == ".rela.dyn")
    out = {}
    for o in range(s["offset"], s["offset"] + s["size"], 24):
        off, info, add = struct.unpack_from("<QQq", data, o)
        t, sym = info & 0xffffffff, info >> 32
        if t == 8:
            out[off] = add
        elif t in (1, 6):
            out[off] = ("sym", sym, add)
    return out


def words(rd, dyn, va):
    raw = rd(va, 64)
    if raw is None or len(raw) < 64:
        return None
    return [dyn.get(va + i, struct.unpack_from("<Q", raw, i)[0]) for i in range(0, 64, 8)]


def is_branch(ins):
    return ins.group(capstone.CS_GRP_JUMP) or ins.group(capstone.CS_GRP_CALL)


def sites(md, body, va):
    out = []
    for ins in md.disasm(body, va):
        for op in ins.operands:
            if op.type == x86.X86_OP_IMM and is_branch(ins):
                if ins.imm_size == 4:
                    out.append((ins.address - va, "code", op.imm))
            elif op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP:
                out.append((ins.address - va, "data", ins.address + ins.size + op.mem.disp))
    return out


def masked(md, body, va):
    b = bytearray(body)
    for ins in md.disasm(body, va):
        o = ins.address - va
        if ins.disp_size == 4 and any(op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP for op in ins.operands):
            b[o + ins.disp_offset:o + ins.disp_offset + 4] = bytes(4)
        if ins.imm_size == 4 and is_branch(ins):
            b[o + ins.imm_offset:o + ins.imm_offset + 4] = bytes(4)
    return bytes(b)


class Cmp:
    def __init__(self):
        self.data, self.text, self.fde_end = census.load_target()
        self.rd, self.name = mapper(self.data)
        self.dyn = dynrel(self.data)
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.md.detail = True
        self.cache = {}

    def body(self, s, e):
        return census.tbytes(self.data, self.text, s, e)

    def fn(self, a):
        if a not in self.cache:
            b = self.body(a, self.fde_end[a])
            self.cache[a] = (masked(self.md, b, a), sites(self.md, b, a))
        return self.cache[a]

    def code_copy(self, a, b, depth):
        fe = self.fde_end
        if a not in fe or b not in fe or fe[a] - a != fe[b] - b:
            return False
        (ma, sa), (mb, sb) = self.fn(a), self.fn(b)
        if ma != mb:
            return False
        if depth <= 0:
            return True
        return all(self.site(k, d1, d2, a, fe[a], b, depth - 1)[0] for (o, k, d1), (_, _, d2) in zip(sa, sb))

    def site(self, k, d1, d2, s1, e1, s2, depth):
        """(ok, class, example) for one site pair; s1/e1 and s2 bound the bodies that hold the sites."""
        if d1 == d2:
            return True, "equal", None
        if s1 <= d1 < e1 and d1 - s1 == d2 - s2:
            return True, "equal-local", None
        if k == "code":
            if self.code_copy(d1, d2, depth):
                return True, "code-copy", None
            l1, l2 = self.fde_end.get(d1, 0) - d1, self.fde_end.get(d2, 0) - d2
            return False, "code-different", f"call/jmp {d1:#x} ({l1} B) vs {d2:#x} ({l2} B)"
        w1, w2 = words(self.rd, self.dyn, d1), words(self.rd, self.dyn, d2)
        if w1 is None or w2 is None:
            return False, "data-unreadable", f"{d1:#x} vs {d2:#x}"
        if w1 == w2:
            return True, "data-equal64", None
        lit = set()
        for i, (a, b) in enumerate(zip(w1, w2)):
            if a == b or i in lit:
                continue
            if isinstance(a, int) and isinstance(b, int) and i + 1 < 8 and w1[i + 1] == w2[i + 1] \
                    and isinstance(w1[i + 1], int) and 0 < w1[i + 1] < 4096 \
                    and self.rd(a, w1[i + 1]) is not None and self.rd(a, w1[i + 1]) == self.rd(b, w1[i + 1]):
                lit.add(i + 1)
                continue
            if isinstance(a, int) and isinstance(b, int) and self.code_copy(a, b, depth):
                continue
            fa = hex(a) if isinstance(a, int) else str(a)
            fb = hex(b) if isinstance(b, int) else str(b)
            return False, "data-different", f"{self.name(d1)} {d1:#x} word{i} {fa} vs {self.name(d2)} {d2:#x} word{i} {fb}"
        return True, "data-pointer-copy", None


def main():
    c = Cmp()
    split = json.loads(SPLIT.read_text())
    rows = [x for x in split["windows"] if x["component"] == "assets" and not x.get("dependency") and x["verdict"] in VERDICTS]
    ext = extents()
    res = []
    for x in sorted(rows, key=lambda r: r["id"]):
        ts, te = ext[x["id"]]
        rs, re_ = ext[x["reference"]]
        tb, rb = c.body(ts, te), c.body(rs, re_)
        st, sr = sites(c.md, tb, ts), sites(c.md, rb, rs)
        mask_equal = len(tb) == len(rb) and masked(c.md, tb, ts) == masked(c.md, rb, rs)
        cls, ex = {}, []
        if [(o, k) for o, k, _ in st] != [(o, k) for o, k, _ in sr]:
            cls["site-layout-differs"] = 1
        for (o, k, d1), (_, _, d2) in zip(st, sr):
            ok, cl, e = c.site(k, d1, d2, ts, te, rs, DEPTH)
            cls[cl] = cls.get(cl, 0) + 1
            if not ok:
                ex.append(f"+{o:#x} {e}")
        diff = bool(ex) or "site-layout-differs" in cls or not mask_equal
        res.append({"id": x["id"], "start": ts, "end": te, "bytes": te - ts, "reference": x["reference"],
                    "split_verdict": x["verdict"], "masked_body_equal": mask_equal, "sites": cls,
                    "different": diff, "examples": ex[:3]})
        print(x["id"], te - ts, x["verdict"], "ref", x["reference"], "masked_equal", mask_equal, "different", diff,
              json.dumps(cls, sort_keys=True))
        for e in ex[:3]:
            print("   ", e)
    n = [r for r in res if r["different"]]
    tot = sum(r["bytes"] for r in res)
    totd = sum(r["bytes"] for r in n)
    print(f"depth {DEPTH} windows {len(res)} bytes {tot} different {len(n)} bytes_different {totd}")
    if "--json" in sys.argv:
        Path(sys.argv[sys.argv.index("--json") + 1]).write_text(json.dumps({"depth": DEPTH, "windows": res}, indent=1) + "\n")


if __name__ == "__main__":
    main()

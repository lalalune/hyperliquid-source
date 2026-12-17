#!/usr/bin/env python3
"""RE-004: independent rule (h) check of the assets twins that RE-001-node115-rule-h-cgu-copy-split marks different.

For each twin window and its reference window (ids from split.json, extents from the registry, or from
retired.json once the windows are retired), decode both node #115 bodies with capstone. Every PC-relative
operand (rel32 call/jmp/jcc and RIP-relative memory) is resolved to its destination VA in each body.
Sites with equal destinations are equal. For a differing site:
  code: both destinations are .text FDE starts; copy if the FDE lengths are equal and the bodies are equal
        after zeroing rel32 immediates and RIP displacements, else different
  data: 8 words at both destinations with .rela.dyn applied (RELATIVE -> addend, 64/GLOB_DAT -> symbol);
        a differing word that points to code counts as a copy when the two functions are copies (as above);
        a differing word followed by an equal length word (&str / &[u8]) counts as a copy when the bytes it
        points to are equal over that length (the same literal emitted twice)
Usage: check.py [--json OUT]
"""
import bisect
import hashlib
import importlib.util
import json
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
    import struct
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
    import struct
    raw = rd(va, 64)
    if raw is None or len(raw) < 64:
        return None
    return [dyn.get(va + i, struct.unpack_from("<Q", raw, i)[0]) for i in range(0, 64, 8)]


def sites(md, body, va):
    out = []
    for ins in md.disasm(body, va):
        for op in ins.operands:
            if op.type == x86.X86_OP_IMM and ins.group(capstone.CS_GRP_JUMP) or op.type == x86.X86_OP_IMM and ins.group(capstone.CS_GRP_CALL):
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
        if ins.imm_size == 4 and (ins.group(capstone.CS_GRP_JUMP) or ins.group(capstone.CS_GRP_CALL)):
            b[o + ins.imm_offset:o + ins.imm_offset + 4] = bytes(4)
    return bytes(b)


def main():
    data, text, fde_end = census.load_target()
    rd, name = mapper(data)
    dyn = dynrel(data)
    shapes = {}

    def copy(a, b):
        if a not in fde_end or b not in fde_end or fde_end[a] - a != fde_end[b] - b:
            return False
        for v in (a, b):
            if v not in shapes:
                shapes[v] = masked(md, census.tbytes(data, text, v, fde_end[v]), v)
        return shapes[a] == shapes[b]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    split = json.loads(SPLIT.read_text())
    rows = [x for x in split["windows"] if x["component"] == "assets" and not x.get("dependency") and x["verdict"] == "different"]
    ext = extents()
    res = []
    tot = 0
    for x in sorted(rows, key=lambda r: r["id"]):
        ts, te = ext[x["id"]]
        rs, re_ = ext[x["reference"]]
        tb, rb = census.tbytes(data, text, ts, te), census.tbytes(data, text, rs, re_)
        st, sr = sites(md, tb, ts), sites(md, rb, rs)
        mask_equal = len(tb) == len(rb) and masked(md, tb, ts) == masked(md, rb, rs)
        cls = {}
        ex = []
        if [(o, k) for o, k, _ in st] != [(o, k) for o, k, _ in sr]:
            cls["site-layout-differs"] = 1
        for (o, k, d1), (_, _, d2) in zip(st, sr):
            if d1 == d2:
                c = "equal"
            elif ts <= d1 < te and rs <= d2 < re_ and d1 - ts == d2 - rs:
                c = "equal-local"
            elif k == "code":
                l1, l2 = fde_end.get(d1, 0) - d1, fde_end.get(d2, 0) - d2
                if copy(d1, d2):
                    c = "code-copy"
                else:
                    c = "code-different"
                    ex.append(f"+{o:#x} call/jmp {d1:#x} ({l1} B) vs {d2:#x} ({l2} B)")
            else:
                w1, w2 = words(rd, dyn, d1), words(rd, dyn, d2)
                if w1 is None or w2 is None:
                    c = "data-unreadable"
                elif w1 == w2:
                    c = "data-equal64"
                else:
                    c = "data-pointer-copy"
                    lit = set()
                    for i, (a, b) in enumerate(zip(w1, w2)):
                        if a != b and isinstance(a, int) and isinstance(b, int) and i + 1 < 8 and w1[i + 1] == w2[i + 1] \
                                and isinstance(w1[i + 1], int) and 0 < w1[i + 1] < 4096 and rd(a, w1[i + 1]) is not None \
                                and rd(a, w1[i + 1]) == rd(b, w1[i + 1]):
                            lit.add(i + 1)
                            continue
                        if i in lit:
                            continue
                        if a != b and not (isinstance(a, int) and isinstance(b, int) and copy(a, b)):
                            c = "data-different"
                            fa = hex(a) if isinstance(a, int) else str(a)
                            fb = hex(b) if isinstance(b, int) else str(b)
                            ex.append(f"+{o:#x} {name(d1)} {d1:#x} word{i} {fa} vs {name(d2)} {d2:#x} word{i} {fb}")
                            break
            cls[c] = cls.get(c, 0) + 1
        diff = cls.get("code-different", 0) + cls.get("data-different", 0) + cls.get("site-layout-differs", 0)
        tot += (te - ts) if diff else 0
        res.append({"id": x["id"], "start": ts, "end": te, "bytes": te - ts, "reference": x["reference"],
                    "masked_body_equal": mask_equal, "sites": cls, "different": bool(diff), "examples": ex[:3]})
        print(x["id"], te - ts, "ref", x["reference"], "masked_equal", mask_equal, json.dumps(cls, sort_keys=True))
        for e in ex[:3]:
            print("   ", e)
    n = sum(r["different"] for r in res)
    print(f"windows {len(res)} different {n} bytes_different {tot}")
    if "--json" in sys.argv:
        Path(sys.argv[sys.argv.index("--json") + 1]).write_text(json.dumps({"windows": res}, indent=1) + "\n")


if __name__ == "__main__":
    main()

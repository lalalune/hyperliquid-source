#!/usr/bin/env python3
"""Re-derive the packet's claims from the pinned #115 binary (read as data only).

1. The SHA-256 of artifacts/node/115/hl-node (tools/x86_115.load_image refuses any other file).
2. The .eh_frame extents of the three begin_block copies, their callers and 0x446bf60, and the
   direct call from each caller to its copy.
3. Census A: in every FDE with a 0x60-stride idiom, `mov r, [b+d]` followed (within 11
   instructions, no intervening write of r or b) by `mov [b+d+8], r`. Only the three
   begin_block copies have pairs at d, d+0x20 and d+0x40 on one base register.
4. Census B: in every FDE with the asset % 10000 constant, stores through a stride-0x60 row
   index (tracker of RE-007-i3916-risk-oracle-row-census). Slot words +0x08/+0x28/+0x48 are
   stored only by 0x446bf60, from the register it also stores at +0x00/+0x20/+0x40.
5. The oracle-row price writers named by RE-007-i3916-risk-oracle-price-write (0x2d193f0, its twin
   0x5180e40, 0x38bb330, 0x38ba5d0, 0x38bb870) make no non-stack qword store at displacement
   +0x08, +0x28 or +0x48.
6. The writer of begin_block state +0x6c: the byte census finds exactly three
   `mov [s+0x74], e; mov r, [s+0x60]; mov [s+0x6c], r` sequences, one in each caller.
7. emulate.py --self-test: vectors.tsv and sequences.tsv re-emulated equal, the three copies
   identical, no stray byte, every instruction mutation changes a result.

    python3 verify.py
"""
import collections
import pathlib
import re
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "research" / "work-items" / "RE-007-i3916-risk-oracle-row-census"))

import capstone  # noqa: E402
from capstone import x86  # noqa: E402
import emulate  # noqa: E402
from x86_115 import load_image  # noqa: E402

EXTENTS = {
    0x2BDF270: 0x2BDF8EE,  # State::begin_block (caller of 0x2bdf8f0)
    0x2BDF8F0: 0x2BEAFA1,  # begin_block copy (slice 0x2be254c..0x2be28ee)
    0x5483850: None,       # caller of 0x54b66b0
    0x54B66B0: 0x54C2AE8,  # begin_block copy (slice 0x54b934c..0x54b96d3)
    0x5483F50: None,       # caller of 0x54a9c70
    0x54A9C70: 0x54B66A2,  # begin_block copy (slice 0x54acba9..0x54acdf4)
    0x446BF60: 0x446C1FA,  # asset registration (oracle.rs:110)
}
CALLS = {0x2BDF499: 0x2BDF8F0, 0x5483A78: 0x54B66B0, 0x5484194: 0x54A9C70}
ROLLERS = {0x2BDF8F0, 0x54A9C70, 0x54B66B0}
PREV_STORES = {0x2BDF2CE: 0x2BDF270, 0x54838BF: 0x5483850, 0x5483FBF: 0x5483F50}
LD = re.compile(r"^qword ptr \[(\w+)(?: \+ (0x[0-9a-f]+|\d+))?\]$")
STRIDE = re.compile(rb"[\x48\x49]\x83[\xc0-\xc7]\x60|[\x48\x49\x4c\x4d]\x8d[\x40-\x7f]\x60|"
                    rb"[\x48\x49]\x81[\xc0-\xc7]\x60\x00\x00\x00|[\x48\x49]\xc1[\xe0-\xe7]\x05|"
                    rb"\x6b[\xc0-\xff]\x60")
MODULO = struct.pack("<Q", 0x346DC5D63886594B)

failures = []


def check(cond, text):
    print(("ok   " if cond else "FAIL ") + text)
    if not cond:
        failures.append(text)


def fdes_with(image, pattern):
    base, text = image.text_bytes()
    out = set()
    for m in pattern.finditer(text):
        try:
            out.add(image.fde(base + m.start()))
        except Exception:
            pass
    return out


def census_a(image):
    base, text = image.text_bytes()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    fns = fdes_with(image, STRIDE)
    pairs = collections.defaultdict(list)
    for s, e in sorted(fns):
        ins = list(md.disasm_lite(text[s - base:e - base], s))
        for k, (a, _, mn, op) in enumerate(ins):
            parts = op.split(", ", 1)
            if mn != "mov" or len(parts) != 2:
                continue
            dst, src = parts
            m = LD.match(src)
            if not m or not re.match(r"^r\w+$", dst) or m.group(1) in ("rsp", "rip", "rbp"):
                continue
            b, d = m.group(1), int(m.group(2), 0) if m.group(2) else 0
            for a2, _, mn2, op2 in ins[k + 1:k + 12]:
                p2 = op2.split(", ", 1)
                if mn2 in ("call", "ret", "jmp"):
                    break
                if mn2 == "mov" and len(p2) == 2 and p2[1] == dst:
                    m2 = LD.match(p2[0])
                    if m2 and m2.group(1) == b and (int(m2.group(2), 0) if m2.group(2) else 0) == d + 8:
                        pairs[s].append((a, b, d))
                        break
                if p2 and p2[0] in (b, dst) and mn2 not in ("cmp", "test"):
                    break
    shaped = set()
    for s, hits in pairs.items():
        by_base = collections.defaultdict(set)
        for _, b, d in hits:
            by_base[b].add(d)
        if any({d, d + 0x20, d + 0x40} <= ds for ds in by_base.values() for d in ds):
            shaped.add(s)
    return len(fns), pairs, shaped


def census_b(image):
    import census as rc
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    base, text = image.text_bytes()
    fns = set()
    for m in re.finditer(re.escape(MODULO), text):
        try:
            fns.add(image.fde(base + m.start()))
        except Exception:
            pass
    stores = collections.defaultdict(list)
    for s, e in sorted(fns):
        f = rc.Function(image, md, s, e)
        scaled = {}
        for i in f.ins:
            ops = i.operands
            if ops and ops[0].type == x86.X86_OP_MEM and i.mnemonic.startswith("mov"):
                o = ops[0]
                b, ix = rc.wide(o.mem.base), rc.wide(o.mem.index)
                disp = None
                if (scaled.get(ix, ("",))[0] == "x96" and o.mem.scale == 1) or \
                        (scaled.get(b, ("",))[0] == "x96" and o.mem.index != 0):
                    disp = o.mem.disp
                elif scaled.get(b, ("",))[0] == "row" and o.mem.index == 0:
                    disp = scaled[b][1] + o.mem.disp
                if disp is not None:
                    src = ops[1].reg if len(ops) == 2 and ops[1].type == x86.X86_OP_REG else None
                    stores[s].append((i.address, disp, src))
            rc.Function._track(i, scaled)
            if i.mnemonic in ("ret", "jmp"):
                scaled.clear()
    return len(fns), stores


def main():
    image = load_image()
    print("target sha256 checked by load_image")
    for start, end in EXTENTS.items():
        got = image.exact_fde(start)
        check(end is None or got[1] == end, "FDE %#x..%#x" % got)
    base, text = image.text_bytes()
    for at, target in CALLS.items():
        off = at - base
        ok = text[off] == 0xE8 and at + 5 + struct.unpack_from("<i", text, off + 1)[0] == target
        check(ok, "call %#x -> %#x" % (at, target))

    n, pairs, shaped = census_a(image)
    total = sum(len(v) for v in pairs.values())
    print("census A: %d FDEs with a 0x60-stride idiom, %d load/store+8 pairs in %d FDEs"
          % (n, total, len(pairs)))
    check(shaped == ROLLERS, "census A: three-slot shape only in %s"
          % ", ".join("%#x" % s for s in sorted(shaped)))
    for s in sorted(ROLLERS):
        check(len(pairs[s]) == 15, "census A: %#x has 15 pairs (3 remainder + 12 unrolled)" % s)

    n, stores = census_b(image)
    daily = {s: [h for h in hs if h[1] % 0x20 == 8 and 0 <= h[1] < 0x60] for s, hs in stores.items()}
    daily = {s: hs for s, hs in daily.items() if hs}
    print("census B: %d FDEs with the modulo constant, row stores in %d: %s"
          % (n, len(stores), ", ".join("%#x" % s for s in sorted(stores))))
    check(set(daily) == {0x446BF60}, "census B: slot word +0x08/+0x28/+0x48 stored only by 0x446bf60")
    reg = stores[0x446BF60]
    px = {d: r for _, d, r in reg if d in (0, 0x20, 0x40)}
    dl = {d: r for _, d, r in reg if d in (8, 0x28, 0x48)}
    check(len(px) == 3 and len(dl) == 3 and len(set(px.values()) | set(dl.values())) == 1,
          "census B: 0x446bf60 stores one register at +0x00/+0x08/+0x20/+0x28/+0x40/+0x48")

    store = re.compile(r"^qword ptr \[(\w+)(?: \+ \w+)? \+ (0x8|0x28|0x48|8)\], ")
    for start in (0x2D193F0, 0x5180E40, 0x38BB330, 0x38BA5D0, 0x38BB870):
        s, e = image.exact_fde(start)
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        hits = [a for a, _, mn, op in md.disasm_lite(text[s - base:e - base], s)
                if mn == "mov" and store.match(op) and store.match(op).group(1) not in ("rsp", "rbp")]
        check(not hits, "%#x: no qword store at +0x08/+0x28/+0x48 %s" % (s, [hex(a) for a in hits]))
    # Positive control: the same filter finds the roll's stores in 0x2bdf8f0.
    s, e = image.exact_fde(0x2BDF8F0)
    hits = {a for a, _, mn, op in md.disasm_lite(text[s - base:e - base], s)
            if mn == "mov" and store.match(op) and store.match(op).group(1) not in ("rsp", "rbp")}
    check({0x2BE2607, 0x2BE260B, 0x2BE2613, 0x2BE2647, 0x2BE264B, 0x2BE2653} <= hits,
          "control: the filter finds the roll stores 0x2be2607..0x2be2653 in 0x2bdf8f0")

    pat = re.compile(rb"\x89[\x40-\x7f]\x74.{2,5}?\x89[\x40-\x7f]\x6c", re.S)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    found = {}
    for m in pat.finditer(text):
        va = base + m.start()
        try:
            s, e = image.fde(va)
        except Exception:
            continue
        for i in md.disasm(text[s - base:e - base], s):
            if va <= i.address <= va + 12 and i.mnemonic == "mov" and i.op_str.startswith("qword ptr [") \
                    and i.op_str.split(",")[0].endswith("+ 0x6c]"):
                found[i.address] = s
    check(found == PREV_STORES, "+0x6c writer sites: %s" % ", ".join(
        "%#x in %#x" % kv for kv in sorted(found.items())))

    rc = emulate.main(["--self-test"])
    check(rc == 0, "emulate.py --self-test")
    print("FAIL" if failures else "OK")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

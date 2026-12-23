#!/usr/bin/env python3
"""DeployerState owner check for node #115 (issue #3920).  Static reads of the ELF only.

Run from anywhere: python3 verify.py
It prints every fact the README states and exits 1 if one does not hold.
"""
import gzip, re, struct, sys
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
NODE = ROOT / "artifacts/node/115/hl-node"
OWNERS = ROOT / "research/work-items/RE-001-node115-function-owners/owners.tsv.gz"
EXPECTING = (0x2773750, 0x3c4d690, 0x4d9c330)
CHAIN = ((0x4102fb0, 0x3c81ab0), (0x3c81ab0, 0x3728550), (0x3728550, 0x3d39490),
         (0x3d39490, 0x3fbade0), (0x3fbade0, 0x3be08f0))
VARIANTS_SLICE = 0x6476260
WANT_VARIANTS = ["registerAndAssociateNamedOutcomeFromTemplate", "registerQuestionFromTemplate",
                 "registerStandaloneOutcomeFromTemplate", "settleOutcome", "settleQuestion"]

fh = open(NODE, "rb")
elf = ELFFile(fh)
loads = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
text = elf.get_section_by_name(".text")
TB, TVA = text.data(), text["sh_addr"]
REL = {}
rd = elf.get_section_by_name(".rela.dyn").data()
for i in range(0, len(rd), 24):
    off, info, add = struct.unpack_from("<QQq", rd, i)
    if info & 0xffffffff == 8:
        REL[off] = add
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True
FAIL = []


def mem(a, n):
    for s in loads:
        if s["p_vaddr"] <= a < s["p_vaddr"] + s["p_filesz"]:
            fh.seek(a - s["p_vaddr"] + s["p_offset"])
            return fh.read(n)
    return None


BOUNDS = {}
with gzip.open(OWNERS, "rt") as f:
    next(f)
    for line in f:
        p = line.split("\t")
        BOUNDS[int(p[0], 16)] = (int(p[1], 16), p[5], p[6], p[7])
STARTS = sorted(BOUNDS)


def func_of(a):
    import bisect
    k = bisect.bisect_right(STARTS, a) - 1
    if k >= 0 and a < BOUNDS[STARTS[k]][0]:
        return STARTS[k]
    return None


def insns(s):
    e = BOUNDS[s][0]
    return list(CS.disasm(mem(s, e - s), s))


def rip_target(i):
    for op in i.operands:
        if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
            return i.address + i.size + op.mem.disp
    return None


def imm2(i):
    return i.mnemonic == "mov" and len(i.operands) == 2 and i.operands[1].type == capstone.x86.X86_OP_IMM


def check(ok, msg):
    print(("ok   " if ok else "FAIL ") + msg)
    if not ok:
        FAIL.append(msg)


print("node", NODE.relative_to(ROOT), "R_X86_64_RELATIVE relocations", len(REL))
print("== 1. the three expecting windows write struct DeployerState")
vt_bases = {}
for a in EXPECTING:
    ins = insns(a)
    lea = [i for i in ins if i.mnemonic == "lea" and rip_target(i)]
    n = [i.operands[1].imm for i in ins if imm2(i)]
    s = mem(rip_target(lea[0]), n[0]) if lea and n else None
    check(s == b"struct DeployerState", "%#x [%#x,%#x) %d B owners.tsv %s writes %r" % (
        a, a, BOUNDS[a][0], BOUNDS[a][0] - a, BOUNDS[a][1], s))
    slots = sorted(o for o, add in REL.items() if add == a)
    print("     .data.rel.ro slots holding %#x: %s" % (a, " ".join("%#x" % o for o in slots)))
    for o in slots:
        vt_bases[o - 0x18] = a
print("== 2. code that loads those vtables (rip-relative lea, vtable base = slot - 0x18)")
loaders = {}
for m in re.finditer(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", TB):
    i = m.start()
    t = TVA + i + 7 + struct.unpack_from("<i", TB, i + 3)[0]
    if t in vt_bases:
        loaders.setdefault(t, []).append(TVA + i)
for base in sorted(vt_bases):
    fs = sorted({func_of(x) for x in loaders.get(base, [])} - {None})
    print("     vtable %#x (expecting %#x): %d lea sites in %d functions: %s" % (
        base, vt_bases[base], len(loaders.get(base, [])), len(fs), " ".join("%#x" % x for x in fs)))
check(any(func_of(x) == 0x4102fb0 for x in loaders.get(0x6481be0, [])),
      "0x4102fb0 [0x4102fb0,%#x) loads vtable 0x6481be0 whose expecting is 0x3c4d690" % BOUNDS[0x4102fb0][0])
print("== 3. direct-call chain from the DeployerState visitor to its map key reader")
for caller, callee in CHAIN:
    sites = [i.address for i in insns(caller) if i.mnemonic == "call"
             and i.operands[0].type == capstone.x86.X86_OP_IMM and i.operands[0].imm == callee]
    check(bool(sites), "%#x calls %#x at %s" % (caller, callee, " ".join("%#x" % x for x in sites)))
print("== 4. VARIANTS slice of the key enum, loaded by 0x3be08f0")
ins = insns(0x3be08f0)
uses = []
for k, i in enumerate(ins):
    if i.mnemonic == "lea" and rip_target(i) == VARIANTS_SLICE:
        imm = [j.operands[1].imm for j in ins[max(0, k - 4):k + 4] if imm2(j)]
        uses.append((i.address, imm))
check(any(5 in u[1] for u in uses), "0x3be08f0 loads VARIANTS %#x at %s with length immediates %s" % (
    VARIANTS_SLICE, " ".join("%#x" % u[0] for u in uses), [u[1] for u in uses]))
names = []
for k in range(5):
    o = VARIANTS_SLICE + 16 * k
    n = struct.unpack("<Q", mem(o + 8, 8))[0]
    names.append(mem(REL[o], n).decode() if o in REL else None)
for n in names:
    print("     variant", n)
check(names == WANT_VARIANTS, "the five variants are the outcome sub-deployer actions")
print("== 6. field-key strings: the assets-registered decoder 0x1ecec00 reads the same struct")


def key_strings(s):
    out = []
    ins = insns(s)
    for k, i in enumerate(ins):
        t = rip_target(i) if i.mnemonic == "lea" else None
        n = [j.operands[1].imm for j in ins[k + 1:k + 4] if imm2(j) and 0 < j.operands[1].imm <= 48] if t else []
        b = mem(t, n[0]) if n else None
        if b and all(32 <= c < 127 for c in b):
            out.append(b.decode())
    return out


ka, kb = key_strings(0x4102fb0), key_strings(0x1ecec00)
print("     0x4102fb0", ka)
print("     0x1ecec00", kb)
check(sorted(ka) == sorted(kb) and ka, "0x4102fb0 and 0x1ecec00 compare the same key strings")
print("== 7. owners.tsv.gz rows (input, not re-derived here)")
for a in (0x4102fb0, 0x1ecec00) + EXPECTING:
    print("     %#x size %d owner %s rule %s evidence %s" % (a, BOUNDS[a][0] - a, *BOUNDS[a][1:]))
print("RESULT", "FAIL %d" % len(FAIL) if FAIL else "PASS")
sys.exit(1 if FAIL else 0)

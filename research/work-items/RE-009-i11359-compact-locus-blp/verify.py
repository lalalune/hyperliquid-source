"""Bind the hl-node reader of Locus child 8 (blp) to pinned node #115 bytes.

Static only: authenticates the ELF, re-runs the Locus capture table
verifier, reads every descriptor of the blp tree (size, visit, create)
through relocations, recovers the (field, descriptor) lanes of each group
visitor and of the two field loops from their stack stores, checks the
option visitors, leaf writers, thunks, constructors, the indexed table
0x46a4150 at exact sites, the three ring-or-tree map visitors with the
shared traversal analyser and their iterators' node layouts, binds the
Rust constants, call sequence and layouts to those facts and applies
mutation controls. With --cargo it also runs the hl-node tests.
"""

import argparse
import copy
import csv
import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path

if not __debug__:
    raise SystemExit("assertions required")
ROOT = Path(__file__).resolve().parents[3]
ITEMS = ROOT / "research/work-items"
TRAVERSAL = ITEMS / "RE-009-node115-tracker-map-traversal"
sys.path[:0] = [str(TRAVERSAL), str(ROOT / "tools")]
import emulate  # noqa: E402
import verify as traversal  # noqa: E402
import x86_115  # noqa: E402
from freeze_snapshot_115 import read_va, relative_relocations  # noqa: E402

Image, text = traversal.Image, traversal.text
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CAPTURES = ITEMS / "RE-009-node115-locus-context-root-captures/captures.tsv"
RUST = ROOT / "src/hl-node/src/checkpoint_root/locus_blp.rs"
LOCUS = ROOT / "src/hl-node/src/checkpoint_root/locus.rs"
TREES = ROOT / "src/hl-node/src/checkpoint_root/ring_maps/trees.rs"
RING_MAPS = ROOT / "src/hl-node/src/checkpoint_root/ring_maps.rs"
UPSTREAM = ("RE-009-node115-locus-context-root-captures",)
# Earlier readers that share ring_maps.rs and trees.rs.
SHARED = ("RE-009-i11359-compact-locus-vlt", "RE-009-i11359-compact-locus-uar", "RE-009-i11359-compact-locus-msc")

BLP, FIELDS, POOL = 0x37146B0, 0x37146B0, 0x3715CD0
TABLE = 0x46A4150
RUNNERS = {0x41AE280: 2, 0x41ADC70: 3, 0x41AD9A0: 4}
QWORD, QWORD_B, F64, BYTE, CLOCK = 0x14199B0, 0x141B3C0, 0x1419900, 0x1419D40, 0x3D5E950
UNITS = (0x41D6980, 0x430B920, 0x3B84CF0)
LEAF, LEAF_B = 0x14196D0, 0x141A020

# descriptor: (size, visit, create)
DESCRIPTORS = {
    0x6479498: (0x150, 0x37146B0, 0x37145D0),   # blp (captures row 0.8)
    0x6465390: (1, BYTE, 0x14193F0),
    0x64652C8: (8, QWORD, LEAF),
    0x6468F98: (8, 0x459CA80, 0x459C7F0),
    0x6468FC0: (8, 0x47126A0, 0x46F53F0),
    0x6468FE8: (48, 0x37162E0, 0x3716280),
    0x64679D8: (8, F64, LEAF),
    0x6469010: (88, 0x37BB420, 0x3714510),
    0x6465430: (16, 0x46F4560, 0x46F4510),
    0x6469038: (16, 0x4306170, 0x41D6130),
    0x6469060: (24, 0x4306A30, 0x41F7BE0),
    0x6465368: (8, 0x46F5490, 0x46F53F0),
    0x6469088: (32, 0x3C5BAB0, 0x3C4D910),
    0x6484D08: (8, QWORD, LEAF),
    0x6484B28: (0, 0x41D6980, 0x41AD060),
    0x64828C8: (8, QWORD, LEAF),
    0x6482968: (8, QWORD, LEAF),
    0x6484948: (8, QWORD_B, 0x141B3B0),
    0x6482708: (12, CLOCK, 0x3D5E820),
    0x646A048: (8, 0x4303B70, 0x4303710),
    0x646A070: (32, 0x3C50680, 0x3C4D910),
    0x6476E40: (8, 0x4305810, 0x4302E60),
    0x6476E68: (176, POOL, 0x3715C50),
    0x6473FF8: (8, QWORD, LEAF),
    0x64679B0: (12, CLOCK, 0x3D5E820),
    0x64653B8: (8, 0x43C6A50, 0x43C6A00),
    0x64653E0: (8, 0x4514270, 0x4512910),
    0x6469FA8: (64, 0x4305BA0, 0x4305B50),
    0x6469FD0: (32, 0x44E9E90, 0x44E9E30),
    0x6469FF8: (8, 0x3F7A8B0, 0x3F7A7F0),
    0x646A020: (16, 0x45148F0, 0x45127D0),
    0x647AE18: (32, 0x37B9500, 0x35C2C10),
    0x646A330: (8, 0x37140A0, 0x3714050),
    0x646A358: (8, 0x3716960, 0x3716950),
    0x648D150: (8, 0x4303B70, 0x4303710),
    0x648ED50: (8, 0x4303720, 0x4303710),
    0x6487B08: (8, QWORD, LEAF),
    0x6487B30: (0, 0x430B920, 0x41AD060),
    0x64741C8: (8, QWORD_B, 0x141B3B0),
    0x6474218: (0, 0x3B84CF0, 0x41AD060),
    0x646A768: (16, 0x4514D70, 0x45127D0),
    0x648EE90: (8, 0x1603EC0, 0x1603EB0),
    0x646A790: (72, TABLE, 0x46A0FB0),
    0x64933B8: (8, 0x4305810, 0x4302E60),
    0x64933E0: (32, 0x35C40D0, 0x35C4070),
    0x648EA08: (8, 0x46F5490, 0x46F53F0),
    0x648EBC0: (8, 0x3F7A8B0, 0x3F7A7F0),
    0x6476BC0: (20, 0x41F8050, 0x43025F0),
    0x6477660: (56, 0x37169C0, 0x3716970),
    0x646A2F0: (32, 0x3C68900, 0x3C4D910),
    0x6477E58: (32, 0x4305C20, 0x4305B00),
    0x647AD50: (16, 0x37BA1F0, 0x3714510),
    0x648F680: (8, QWORD, LEAF),
}
# Thunks: one indirect jump through a relocated slot; slot targets.
THUNKS = {0x459CA80: 0x64DF530, 0x4303B70: 0x64DF530, 0x4303720: 0x64DF530, 0x3716960: 0x64DF530,
          0x4305810: 0x64DF538, 0x1603EC0: 0x64DF4D0, 0x1603EB0: 0x64DF4C8, 0x4303710: 0x64DF550,
          0x459C7F0: 0x64DF550, 0x3716950: 0x64DF550, 0x41AD060: 0x64DF4F8, 0x141B3B0: 0x64DF4F8,
          0x41F8050: 0x64DF600}
SLOTS = {0x64DF530: QWORD, 0x64DF538: QWORD, 0x64DF4D0: F64, 0x64DF4C8: LEAF, 0x64DF550: LEAF,
         0x64DF4F8: LEAF_B, 0x64DF600: 0x141B9B0}
# Constructors: number of children.
CREATES = {0x37145D0: 22, 0x3715C50: 10, 0x3716280: 3, 0x3714510: 2, 0x46F4510: 2, 0x41D6130: 2,
           0x41F7BE0: 2, 0x3C4D910: 3, 0x3716970: 2, 0x3F7A7F0: 2, 0x46F53F0: 2, 0x43C6A00: 2,
           0x3714050: 2, 0x35C2C10: 4, 0x4305B00: 2, 0x4305B50: 2, 0x44E9E30: 4, 0x4512910: 2,
           0x45127D0: 2, 0x46A0FB0: 3, 0x35C4070: 3}
# Option tag tuples (constant, value) with qword descriptor 0x648e1f0.
TAG_TUPLES = {0x648E5D8: (0x459280, 1), 0x648E5E8: (0x459348, 0)}

# Field loops: (field, descriptor) at [rsp+0x38+0x10*i], node arity check.
LOOPS = {
    FIELDS: [(0x148, 0x6465390), (0x149, 0x6465390), (0x14A, 0x6465390), (0x14B, 0x6465390),
             (0x110, 0x64652C8), (0x118, 0x64652C8), (0x14C, 0x6465390), (0x120, 0x6468F98),
             (0x128, 0x6468FC0), (0x58, 0x6468FE8), (0x130, 0x64679D8), (0x138, 0x64679D8),
             (0x0, 0x6469010), (0xA8, 0x6465430), (0xB8, 0x6469038), (0xC8, 0x6469038),
             (0xF8, 0x6469060), (0xD8, 0x6469038), (0xE8, 0x6469038), (0x14D, 0x6465390),
             (0x140, 0x6465368), (0x88, 0x6469088)],
    POOL: [(0xA0, 0x64679B0), (0x18, 0x64653B8), (0x20, 0x64653B8), (0x28, 0x64653B8),
           (0x30, 0x64653E0), (0x38, 0x64653E0), (0x40, 0x6469FA8), (0x80, 0x6469FD0),
           (0x10, 0x6469FF8), (0x0, 0x646A020)],
}
LOOP_SITES = {FIELDS: (0x37148F9, 0x3714C05), POOL: (0x3715DD0, 0x3715F85)}

# Group visitors: runner and lanes of ("f", field, desc) / ("c", value, desc).
U = lambda q, z: [[("f", 0, q)], [("f", 8, z)]]  # noqa: E731
GROUPS = {
    0x47126A0: (0x41AE280, U(0x6484D08, 0x6484B28)),
    0x46F5490: (0x41AE280, U(0x64828C8, 0x6484B28)),
    0x43C6A50: (0x41AE280, U(0x6487B08, 0x6487B30)),
    0x37140A0: (0x41AE280, U(0x6487B08, 0x6487B30)),
    0x3F7A8B0: (0x41AE280, U(0x64741C8, 0x6474218)),
    0x4306170: (0x41AE280, [[("f", 8, 0x6482968)], [("f", 0, 0x6484948)]]),
    0x4306A30: (0x41AE280, [[("f", 0, 0x6482968)], [("f", 8, 0x6482708)]]),
    0x37162E0: (0x41ADC70, [[("f", 0x28, 0x6465390)], [("f", 0x20, 0x646A048)], [("f", 0, 0x646A070)]]),
    0x37BB420: (0x41AE280, [[("f", 0, 0x646A768)], [("f", 0x10, 0x646A790)]]),
    0x37169C0: (0x41AE280, [[("f", 0x20, 0x6469060)], [("f", 0, 0x646A2F0)]]),
    0x4305C20: (0x41AE280, [[("f", 0, 0x647AD50), ("f", 0x10, 0x647AD50)], [("c", 2, 0x64652C8)]]),
    0x4305BA0: (0x41AE280, [[("f", 0, 0x647AE18), ("f", 0x20, 0x647AE18)], [("c", 2, 0x64652C8)]]),
    0x37BA1F0: (0x41AE280, [[("f", 0, 0x64653B8)], [("f", 8, 0x646A330)]]),
    0x35C40D0: (0x41ADC70, [[("f", 0x10, 0x64653E0)], [("f", 0x18, 0x64653E0)], [("f", 0, 0x6465408)]]),
    0x37B9500: (0x41AD9A0, [[("f", 0, 0x646A330)], [("f", 8, 0x64653B8)], [("f", 0x10, 0x64653B8)],
                            [("f", 0x18, 0x646A358)]]),
    0x44E9E90: (0x41AD9A0, [[("f", 8 * i, 0x648D150)] for i in range(4)]),
}
# Options: tag test, payload descriptor (Some arm passes field + payload).
OPTIONS = {0x4514D70: ("cmp dword ptr [rdi], 1", 0x648EE90, 8),
           0x45148F0: ("cmp dword ptr [rdi], 1", 0x648ED50, 8),
           0x4513BF0: ("cmp dword ptr [rdi], 1", 0x648EA08, 8),
           0x4514270: ("cmp qword ptr [rdi], 0", 0x648EBC0, 0)}
DESCRIPTORS[0x6465408] = (16, 0x4513BF0, 0x45127D0)

# Maps: (key descriptor, value descriptor, count descriptor).
MAPS = {0x3C50680: (0x6476E40, 0x6476E68, 0x6473FF8),
        0x3C5BAB0: (0x6476BC0, 0x6477660, 0x6473FF8),
        0x3C68900: (0x6476E40, 0x6477E58, 0x6473FF8)}
# Iterator return blocks: (site, text) giving keys base, key step, values base/step.
RETURNS = {
    0x37C8120: {0x37C82E1: "lea rax, [rcx + rcx*4]", 0x37C82E5: "lea rax, [rdx + rax*4]",
                0x37C82E9: "add rax, 0x270", 0x37C82EF: "imul rcx, rcx, 0x38", 0x37C82F6: "add rdx, 8"},
    0x37C9030: {0x37C9201: "lea rax, [rcx + rdx*8]", 0x37C9205: "add rax, 0x168",
                0x37C920B: "shl rdx, 5", 0x37C920F: "add rdx, rcx"},
    0x37CCD60: {0x37CCF31: "lea rax, [rsi + rcx*8]", 0x37CCF35: "add rax, 0x798",
                0x37CCF3B: "imul rdx, rcx, 0xb0", 0x37CCF42: "add rdx, rsi"},
}
# keys base, key width, values base, value width (from RETURNS).
TREE_SLOTS = {0x37C8120: (0x270, 20, 8, 0x38), 0x37C9030: (0x168, 8, 0, 0x20), 0x37CCD60: (0x798, 8, 0, 0xB0)}

SITES = {
    TABLE: {
        0x46A4161: "mov r13, qword ptr [rdi + 0x30]",     # count word
        0x46A4220: "mov rcx, qword ptr [rdi + 0x10]",     # dense length
        0x46A4237: "mov r13, qword ptr [rdi + 8]",        # row pointer
        0x46A423B: "shl rcx, 4",                          # 0x30 = 0x10 * 3
        0x46A423F: "lea rbp, [rcx + rcx*2]",
        0x46A424A: "@64933b8",                            # key descriptor
        0x46A4251: "@64933e0",                            # value descriptor
        0x46A426C: "mov qword ptr [rax + rcx], r13",      # value = row + 0
        0x46A4270: "add r13, 0x30",
        0x46A4281: "add rbp, -0x30",
        0x46A4297: "lea rax, [r13 + 0x28]",               # key = row + 0x28
        0x46A42FC: "@648f680",                            # count descriptor
        0x46A433A: "call 0x41adc70",
    },
    0x46F4560: {
        0x46F4586: "cmp qword ptr [rsi + 0x10], 2",
        0x46F4590: "lea r14, [rdi + 8]",
        0x46F45B9: "mov rdi, r14",                         # child 0: field + 8
        0x46F45BF: "@64df530",
        0x46F45CC: "add rbx, 0x18",                        # child 1: field + 0
        0x46F45F1: "mov rsi, rbx",
        0x46F45FF: "@64df5d0",
    },
    QWORD_B: {0x141B3C5: "mov rcx, qword ptr [rdi]", 0x141B3EC: "mov qword ptr [rdx + rax], rcx",
              0x141B3F0: "add rax, 8"},
    F64: {0x1419905: "movsd xmm0, qword ptr [rdi]", 0x141992E: "movsd qword ptr [rcx + rax], xmm0",
          0x1419933: "add rax, 8"},
    BYTE: {0x1419D45: "movzx ecx, byte ptr [rdi]"},
    0x41AE280: {0x41AE2A9: "cmp qword ptr [rdi + 0x10], 2"},
    0x41ADC70: {0x41ADC99: "cmp qword ptr [rdi + 0x10], 3"},
    0x41AD9A0: {0x41AD9C9: "cmp qword ptr [rdi + 0x10], 4"},
}
SLOTS[0x64DF5D0] = QWORD_B
SITES[0x37146B0] = {0x37148F9: "cmp qword ptr [rsi + 0x10], 0x16", 0x3714BBA: "call qword ptr [rbx + 0x18]",
                    0x3714BD2: "cmp qword ptr [r14], r12", 0x3714BDF: "call qword ptr [rbx + 0x20]",
                    0x3714C05: "cmp rcx, 0x210", 0x3714C17: "add rcx, 0x18"}
SITES[POOL] = {0x3715DD0: "cmp qword ptr [rsi + 0x10], 0xa", 0x3715F85: "cmp rcx, 0xf0"}


def rip(ins):
    return ins.address + ins.size + ins.disp


NUM = r"(0x[0-9a-f]+|\d+)"


def interpret(body):
    """Symbolic stack stores of a straight-line visitor: registers hold
    ("f", field offset), ("d", rip address), ("s", stack offset) or
    ("c", immediate); returns the stores and the runner call (target, rsi)."""
    regs = {"rdi": ("f", 0)}
    stores, call = {}, None
    for i in body:
        t = text(i)
        if m := re.fullmatch(rf"lea (\w+), \[rdi \+ {NUM}\]", t):
            regs[m[1]] = ("f", int(m[2], 0))
        elif m := re.fullmatch(r"lea (\w+), \[rip [+-] 0x[0-9a-f]+\]", t):
            regs[m[1]] = ("d", rip(i))
        elif m := re.fullmatch(rf"lea (\w+), \[rsp(?: \+ {NUM})?\]", t):
            regs[m[1]] = ("s", int(m[2] or "0", 0))
        elif (m := re.fullmatch(rf"add rdi, {NUM}", t)) and regs.get("rdi", ("",))[0] == "f":
            regs["rdi"] = ("f", regs["rdi"][1] + int(m[1], 0))
        elif m := re.fullmatch(rf"mov qword ptr \[rsp(?: \+ {NUM})?\], (\w+)", t):
            at = int(m[1] or "0", 0)
            if re.fullmatch(NUM, m[2]):
                stores[at] = ("c", int(m[2], 0))
            elif m[2] in regs:
                stores[at] = regs[m[2]]
            else:
                stores.pop(at, None)
        elif m := re.fullmatch(r"mov (\w+), rsp", t):
            regs[m[1]] = ("s", 0)
        elif m := re.fullmatch(r"mov (\w+), (\w+)", t):
            if m[2] in regs:
                regs[m[1]] = regs[m[2]]
            else:
                regs.pop(m[1], None)
        elif m := re.fullmatch(r"call (0x[0-9a-f]+)", t):
            call = (int(m[1], 16), regs.get("rsi"))
        elif m := re.match(r"\w+ (\w+)(?:,|$)", t):
            regs.pop(m[1], None)
    return stores, call


def lanes(stores, call):
    target, rsi = call
    out = []
    for k in range(RUNNERS.get(target, 0)):
        ptr, count = stores.get(rsi[1] + 16 * k), stores.get(rsi[1] + 16 * k + 8)
        assert ptr[0] == "s" and count[0] == "c"
        items = []
        for j in range(count[1]):
            value, desc = stores[ptr[1] + 16 * j], stores[ptr[1] + 16 * j + 8]
            assert desc[0] == "d"
            if value[0] == "f":
                items.append(("f", value[1], desc[1]))
            else:
                assert value[0] == "s" and stores[value[1]][0] == "c"
                items.append(("c", stores[value[1]][1], desc[1]))
        out.append(items)
    return target, out


def normalized(image, start):
    end, _, body = image.decode(start)
    out = []
    for i in body:
        t = text(i)
        if "[rip " in t:
            t = t.split("[")[0] + "@"
        elif i.mnemonic.startswith("j") or i.mnemonic == "call":
            try:
                target = int(i.op_str, 16)
                t = f"{i.mnemonic} " + (f"+{target - start:#x}" if start <= target < end else f"{target:#x}")
            except ValueError:
                pass
        out.append(t)
    return out


def binary_facts(image, rel):
    fails = []

    def expect(cond, what):
        if not cond:
            fails.append(what)

    data = image.data
    for desc, (size, visit, create) in DESCRIPTORS.items():
        expect(int.from_bytes(read_va(data, desc + 8, 8), "little") == size, f"{desc:#x} size")
        expect(rel.get(desc + 0x18) == visit, f"{desc:#x} visit")
        expect(rel.get(desc + 0x20) == create, f"{desc:#x} create")
    for slot, target in SLOTS.items():
        expect(rel.get(slot) == target, f"slot {slot:#x}")
    for thunk, slot in THUNKS.items():
        _, _, body = image.decode(thunk)
        expect(len(body) == 1 and text(body[0]).startswith("jmp qword ptr [rip") and rip(body[0]) == slot,
               f"thunk {thunk:#x}")
    for create, arity in CREATES.items():
        _, _, body = image.decode(create)
        sets = [text(i) for i in body if re.fullmatch(r"mov qword ptr \[rbx \+ 0x10\], \w+", text(i))]
        expect(sets == [f"mov qword ptr [rbx + 0x10], {arity:#x}" if arity > 9 else
                        f"mov qword ptr [rbx + 0x10], {arity}"], f"create {create:#x} {sets}")
    for tup, (const, value) in TAG_TUPLES.items():
        expect(rel.get(tup) == const and rel.get(tup + 8) == 0x648E1F0, f"tag tuple {tup:#x}")
        expect(int.from_bytes(read_va(data, const, 8), "little") == value, f"tag constant {const:#x}")
    for va, sites in SITES.items():
        _, _, body = image.decode(va)
        by_va = {i.address: i for i in body}
        for site, want in sites.items():
            i = by_va.get(site)
            if i is None:
                fails.append(f"{site:#x} not an instruction")
                continue
            ok = ("[rip " in text(i) and rip(i) == int(want[1:], 16)) if want.startswith("@") else text(i) == want
            expect(ok, f"{site:#x}: {text(i)} != {want}")
    # Zero-sized visitors write nothing: the same five instructions.
    bodies = {tuple(text(i) for i in image.decode(u)[2]) for u in UNITS}
    expect(bodies == {("xor eax, eax", "cmp rax, qword ptr [rsi]", "seto al", "shl al, 2", "ret")},
           f"unit visitors {bodies}")
    # The two qword writers differ only in where they stage the value.
    for va, want in LOOPS.items():
        _, _, body = image.decode(va)
        stores, _ = interpret(body)
        got = []
        for k in range(len(want) + 1):
            f, d = stores.get(0x38 + 0x10 * k), stores.get(0x40 + 0x10 * k)
            if not (f and d and f[0] == "f" and d[0] == "d"):
                break
            got.append((f[1], d[1]))
        expect(got == want, f"loop {va:#x}: {[(hex(a), hex(b)) for a, b in got]}")
    for va, want in GROUPS.items():
        _, _, body = image.decode(va)
        try:
            got = lanes(*interpret(body))
        except (AssertionError, KeyError, TypeError) as e:
            got = repr(e)
        expect(got == want, f"group {va:#x}: {got}")
    twins = {}
    for va, (test, payload, field) in OPTIONS.items():
        _, _, body = image.decode(va)
        t = [text(i) for i in body]
        expect(test in t, f"option {va:#x} test")
        leas = [rip(i) for i in body if text(i).startswith("lea rcx, [rip")]
        expect(leas == [payload, 0x648E5D8, 0x648E5E8], f"option {va:#x} descriptors {leas}")
        expect(("add rdi, 8" in t) == (field == 8), f"option {va:#x} payload field")
        expect("mov qword ptr [rsp + 0x10], 0" in t and "mov qword ptr [rsp + 0x10], 1" in t
               and "call 0x41ae280" in t, f"option {va:#x} arms")
        twins.setdefault(test, set()).add(tuple(normalized(image, va)))
    expect(len(twins["cmp dword ptr [rdi], 1"]) == 1, "dword option twins")
    facts = {"maps": {}, "layouts": {}}
    for va, (key, value, count) in MAPS.items():
        try:
            m, _, _ = traversal.analyse(image, va)
        except (AssertionError, StopIteration, ValueError) as e:
            fails.append(f"map {va:#x}: {e!r}")
            continue
        _, _, body = image.decode(va)
        leas = [rip(i) for i in body if re.fullmatch(r"lea \w+, \[rip [+-] 0x[0-9a-f]+\]", text(i))]
        expect(leas == [key, value, count], f"map {va:#x} descriptors {[hex(x) for x in leas]}")
        facts["maps"][va] = (int(m["stride"], 16), int(m["value_offset"], 16), int(m["tree_iterator"], 16))
    for it, sites in RETURNS.items():
        _, _, body = image.decode(it)
        by_va = {i.address: text(i) for i in body}
        for site, want in sites.items():
            expect(by_va.get(site) == want, f"iterator {it:#x} {site:#x}: {by_va.get(site)}")
    return fails, facts


def tree_layouts():
    xi = x86_115.load_image()
    out = {}
    for it, (keys, key, values, width) in TREE_SLOTS.items():
        lay = emulate.iterator_layout(xi, it)
        out[it] = (lay["parent"], keys, values, width, lay["len"], lay["edges"], lay["parent_idx"], key)
    return out


def executed_trees():
    """Run each map visitor's tree arm with its iterator on synthetic node
    images (traversal emulator): fit the key and value slots and check the
    in-order hand-over for every prefix count, the overrun panic and a null
    root."""
    xi = x86_115.load_image()
    out = {}
    for va, it in ((0x3C50680, 0x37CCD60), (0x3C5BAB0, 0x37C8120), (0x3C68900, 0x37C9030)):
        layout = emulate.iterator_layout(xi, it)
        emu = emulate.Emulator(xi, va, 0x41ADC70, it, True)
        fit = emulate.slot_map(emu, layout)
        runs, failures = traversal.tree_runs(emu, layout, fit)
        assert failures == 0, (hex(va), failures)
        assert emulate.tree_pairs(emu, emulate.Tree(3, layout), 3, root=0) == [], hex(va)
        keys, key, values, width = TREE_SLOTS[it]
        assert fit == {"key_offset": keys, "key_size": key, "value_offset": values, "value_size": width}, fit
        out[va] = (it, runs)
    return out


def kind(desc):
    """Leaf or group shape of a descriptor, from its visitor."""
    visit = DESCRIPTORS[desc][1]
    visit = SLOTS.get(THUNKS.get(visit), visit)
    if visit == BYTE:
        return "byte"
    if visit in (QWORD, QWORD_B, F64):
        return "word"
    if visit == CLOCK:
        return "clock"
    if visit in GROUPS:
        runner, ls = GROUPS[visit]
        shape = [[kind(d) for (_, _, d) in lane] for lane in ls]
        if shape == [["word"], ["zero"]]:
            return "unit"
        if visit in (0x4306170,) and shape == [["word"], ["word"]]:
            return "pair"
        return visit
    if visit in UNITS:
        return "zero"
    if visit == 0x46F4560:
        return "pair"
    return visit


def rust_calls(source, fn):
    body = source[source.index(f"fn {fn}("):]
    body = body[:body.index("\n}\n")]
    return body


def implementation_checks(row, facts, layouts, source, locus, trees, ring_maps):
    fails = []

    def const(name):
        m = re.search(rf"const {name}: usize = (0x[0-9a-f]+|\d+);", source)
        return int(m[1], 0) if m else None

    def pairs(name):
        m = re.search(rf"const {name}: \[\(u64, usize\); \d+\] = \[([^;]*)\];", source)
        return [tuple(int(x, 0) for x in p.split(", ")) for p in re.findall(r"\(([^)]*)\)", m[1])] if m else None

    def single(name):
        m = re.search(rf"const {name}: \(u64, usize\) = \((\w+), (\w+)\);", source)
        return (int(m[1], 0), int(m[2], 0)) if m else None

    if row["key"] != "blp" or int(row["visit"], 16) != BLP or int(row["descriptor"], 16) != 0x6479498:
        fails.append("captures row 0.8")
    top = LOOPS[FIELDS]
    kinds = [(i, off, kind(d)) for i, (off, d) in enumerate(top)]
    by = lambda k: [(i, off) for i, off, kk in kinds if kk == k]  # noqa: E731
    want = {"BLP": int(row["compact_offset"], 16), "BLP_LEN": DESCRIPTORS[0x6479498][0]}
    for k, v in want.items():
        if const(k) != v:
            fails.append(f"{k} {const(k)} != {v}")
    if (pairs("BYTES") or []) + [single("LAST_BYTE")] != by("byte"):
        fails.append(f"BYTES {pairs('BYTES')} {single('LAST_BYTE')} != {by('byte')}")
    if pairs("WORDS") != by("word"):
        fails.append(f"WORDS {pairs('WORDS')} != {by('word')}")
    if pairs("UNITS") != by("unit"):
        fails.append(f"UNITS {pairs('UNITS')} != {by('unit')}")
    if pairs("PAIRS") != by("pair"):
        fails.append(f"PAIRS {pairs('PAIRS')} != {by('pair')}")
    for name, visitor in (("STAMP", 0x4306A30), ("POOLS", 0x37162E0), ("LEDGER", 0x37BB420), ("USERS", 0x3C5BAB0)):
        if single(name) != by(visitor)[0] or len(by(visitor)) != 1:
            fails.append(f"{name} {single(name)} != {by(visitor)}")
    # Map and table geometry.
    for name, va in (("POOL_ROW", 0x3C50680), ("USER_ROW", 0x3C5BAB0), ("SLOT_ROW", 0x3C68900)):
        if const(name) != facts["maps"].get(va, (None,))[0]:
            fails.append(f"{name} {const(name)}")
    want = {"TABLE_ROW": 0x30, "TABLE_KEY": 0x28, "ROWS": 8, "LEN": 0x10, "COUNT": 0x30}
    for k, v in want.items():
        if const(k) != v:
            fails.append(f"{k} {const(k)} != {v}")
    value_offsets = {va: m[1] for va, m in facts["maps"].items()}
    if value_offsets != {0x3C50680: 8, 0x3C5BAB0: 0x18, 0x3C68900: 8} \
            or "ring_maps::word_entries(map, POOL_ROW, allocations" not in source \
            or "ring_maps::word_entries(&v[..32], SLOT_ROW, allocations" not in source \
            or "ring_maps::entries(map, USER_ROW, allocations" not in source \
            or "let offset = if key == 8 { 8 } else { offset };" not in ring_maps \
            or "keyed(field, stride, 20, allocations, append)" not in ring_maps \
            or "keyed(field, stride, 8, allocations, append)" not in ring_maps:
        fails.append("map readers and ring value offsets")
    rust_layouts = {int(k): tuple(int(x, 0) for x in v.split(", "))
                    for k, v in re.findall(r"^ +(\d+) => \(([^)]*)\),$", trees, re.M)}
    for va, (stride, voff, it) in facts["maps"].items():
        parent, keys, values, width, length, edges, pidx, key = layouts[it]
        if rust_layouts.get(stride) != (parent, keys, values, width, length, edges) or pidx != length - 2 \
                or width != stride - voff or keys + 11 * key != pidx:
            fails.append(f"tree layout {stride}: {rust_layouts.get(stride)} vs {layouts[it]}")
    if "let k = self.layout.keys + i * self.key;" not in trees:
        fails.append("tree key width")
    # Pool value (0x3715cd0): the call sequence follows the loop order.
    pool = rust_calls(source, "pool")
    calls = re.findall(r"sink\.(\w+)\(&p\((\d+)\), v, (0x[0-9a-f]+|\d+)", pool)
    shape = {"unit": "unit", "word": "qword", "clock": "clock", 0x4514270: "nonzero", 0x45148F0: "option"}
    want = [(shape[kind(d)], str(i), off) for i, (off, d) in enumerate(LOOPS[POOL]) if kind(d) in shape]
    if [(m, i, int(o, 0)) for m, i, o in calls] != want:
        fails.append(f"pool calls {calls} != {want}")
    rec = [(r[0], r[1], r[2]) for r in re.findall(r"s\.(\w+)\(&at\(q, (\d)\), v, o(?: \+ (0x[0-9a-f]+|\d+))?\)", pool)]
    want_rec = [(("unit" if kind(d) == "unit" else "qword"), str(j), "" if f == 0 else hex(f) if f > 9 else str(f))
                for j, [(_, f, d)] in enumerate(GROUPS[0x37B9500][1])]
    if rec != want_rec or "let o = 0x40 + o;" not in pool or "pair_array(sink, &p(6), 0x20," not in pool \
            or "sink.qword(&at(&p(7), i), v, 0x80 + 8 * i as usize);" not in pool \
            or "sink.option(&p(9), v, 0, |s, q| s.qword(q, v, 8))" not in pool:
        fails.append(f"pool records {rec} != {want_rec}")
    table = rust_calls(source, "table")
    if "sink.nonzero(&at(&value, 0), row, 0x10);" not in table or "sink.nonzero(&at(&value, 1), row, 0x18);" \
            not in table or "sink.option(&at(&value, 2), row, 0, |s, q| s.unit(q, row, 8))?;" not in table:
        fails.append("table value calls")
    user = rust_calls(source, "user")
    if "sink.qword(&at(&at(path, 0), 0), v, 0x20);" not in user or "sink.clock(&at(&at(path, 0), 1), v, 0x28);" \
            not in user or "pair_array(sink, &at(&slots, 1), 0x10," not in user \
            or "s.unit(&at(q, 0), value, o);" not in user or "s.unit(&at(q, 1), value, o + 8);" not in user:
        fails.append("user value calls")
    if "fn pair(&mut self, path: &[u64], b: &[u8], off: usize) {\n        self.qword(&at(path, 0), b, off + 8);\n" \
            "        self.qword(&at(path, 1), b, off);" not in source:
        fails.append("pair order")
    if "sink.put(&[i, 0], &b[off + 0x28..off + 0x29]);\n    sink.qword(&[i, 1], b, off + 0x20);" not in source \
            or "sink.option(&[i, 0], b, off, |s, q| s.qword(q, b, off + 8))?;" not in source \
            or "table(&mut sink, &[i, 1], &b[off + 0x10..off + 0x58], allocations)?;" not in source:
        fails.append("pools/ledger wiring")
    if "children[8] = locus_blp::subtree(\n        &image[locus_blp::BLP..locus_blp::BLP + locus_blp::BLP_LEN]," \
            not in locus:
        fails.append("locus child 8 wiring")
    return fails


def file_offset(image, va):
    for s in image.sections:
        if s["type"] != 8 and s["address"] <= va < s["address"] + s["size"]:
            return s["offset"] + va - s["address"]
    raise KeyError(hex(va))


def patched(image, va, owner, old, new):
    _, _, body = image.decode(owner)
    ins = next(i for i in body if i.address == va)
    k = bytes(ins.bytes).rindex(bytes([old]))
    clone = copy.copy(image)
    data = bytearray(image.data)
    data[file_offset(image, va) + k] = new
    clone.data = bytes(data)
    return clone


def controls(image, rel, row, facts, layouts, texts):
    caught = total = 0
    for slot in (0x6479498 + 0x18, 0x6469010 + 0x18, 0x6465430 + 0x18, 0x6476E68 + 0x18, 0x646A2F0 + 0x18,
                 0x6484B28 + 0x18, 0x64DF4D0, 0x648E5D8, 0x6477660 + 0x18, 0x64DF5D0):
        wrong = dict(rel)
        wrong[slot] = wrong.get(slot, 0) + 0x10
        total += 1
        caught += bool(binary_facts(image, wrong)[0])
    _, _, body = image.decode(FIELDS)
    lea148 = next(i.address for i in body if text(i) == "lea rax, [rdi + 0x148]")
    lea58 = next(i.address for i in body if text(i) == "lea rcx, [rdi + 0x58]")
    for va, owner, old, new in (
            (lea148, FIELDS, 0x48, 0x47),        # first byte field
            (lea58, FIELDS, 0x58, 0x50),         # pools field
            (0x37148F9, FIELDS, 0x16, 0x15),     # 22 children
            (0x3715DD0, POOL, 0x0A, 0x0B),       # 10 children
            (0x46A4161, TABLE, 0x30, 0x38),      # count word
            (0x46A4297, TABLE, 0x28, 0x20),      # key offset
            (0x46A4270, TABLE, 0x30, 0x28),      # stride
            (0x46F4590, 0x46F4560, 0x08, 0x10),  # pair child 0 field
            (0x37C82E9, 0x37C8120, 0x70, 0x78),  # user tree keys
            (0x37CCF3B, 0x37CCD60, 0xB0, 0xB8),  # pool tree value width
            (0x141B3F0, QWORD_B, 0x08, 0x04)):   # qword writer width
        total += 1
        caught += bool(binary_facts(patched(image, va, owner, old, new), rel)[0])
    for target, old, new in (
            ("rust", "const BLP: usize = 0x670;", "const BLP: usize = 0x678;"),
            ("rust", "(2, 0x14a), (3, 0x14b)", "(2, 0x14b), (3, 0x14a)"),
            ("rust", "(10, 0x130), (11, 0x138)", "(10, 0x138), (11, 0x130)"),
            ("rust", "const UNITS: [(u64, usize); 2] = [(8, 0x128), (20, 0x140)];",
             "const UNITS: [(u64, usize); 2] = [(8, 0x128), (20, 0x138)];"),
            ("rust", "(17, 0xd8)", "(17, 0xe8)"),
            ("rust", "const USER_ROW: usize = 0x50;", "const USER_ROW: usize = 0x48;"),
            ("rust", "const TABLE_KEY: usize = 0x28;", "const TABLE_KEY: usize = 0x20;"),
            ("rust", "sink.unit(&p(8), v, 0x10);", "sink.unit(&p(8), v, 0x18);"),
            ("rust", "sink.nonzero(&p(4), v, 0x30);", "sink.unit(&p(4), v, 0x30);"),
            ("rust", "s.qword(&at(q, 3), v, o + 0x18);", "s.unit(&at(q, 3), v, o + 0x18);"),
            ("rust", "self.qword(&at(path, 0), b, off + 8);\n        self.qword(&at(path, 1), b, off);",
             "self.qword(&at(path, 0), b, off);\n        self.qword(&at(path, 1), b, off + 8);"),
            ("rust", "sink.clock(&at(&at(path, 0), 1), v, 0x28);", "sink.clock(&at(&at(path, 0), 1), v, 0x20);"),
            ("trees", "80 => (0, 0x270, 8, 56, 0x34e, 0x350),", "80 => (0, 0x270, 8, 56, 0x34c, 0x350),"),
            ("trees", "184 => (0x790, 0x798, 0, 176, 0x7f2, 0x7f8),", "184 => (0x790, 0x790, 0, 176, 0x7f2, 0x7f8),"),
            ("ring_maps", "let offset = if key == 8 { 8 } else { offset };", "let offset = offset;"),
            ("locus", "children[8] = locus_blp::subtree", "children[10] = locus_blp::subtree")):
        t = dict(texts)
        assert t[target].count(old) == 1, old
        t[target] = t[target].replace(old, new)
        total += 1
        caught += bool(implementation_checks(row, facts, layouts, t["rust"], t["locus"], t["trees"], t["ring_maps"]))
    return caught, total


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cargo", action="store_true", help="also run the hl-node tests")
    args = parser.parse_args()
    image = Image()
    image.md.detail = True
    assert hashlib.sha256(image.data).hexdigest() == SHA
    print(f"PASS: authenticated node #115 {SHA} ({len(image.data):,} bytes)")
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    for item in UPSTREAM:
        run = subprocess.run([sys.executable, "-B", str(ITEMS / item / "verify.py")],
                             cwd=ROOT, env=env, capture_output=True, text=True)
        assert run.returncode == 0, f"{item}: {run.stdout}{run.stderr}"
        print(f"PASS: upstream {item}/verify.py")
    for item in SHARED:
        run = subprocess.run([sys.executable, "-B", str(ITEMS / item / "verify.py")],
                             cwd=ROOT, env=env, capture_output=True, text=True)
        assert run.returncode == 0, f"{item}: {run.stdout}{run.stderr}"
        print(f"PASS: shared ring_maps reader {item}/verify.py")
    with CAPTURES.open(newline="") as f:
        rows = {r["path"]: r for r in csv.DictReader(f, delimiter="\t")}
    rel = relative_relocations(image.data)
    fails, facts = binary_facts(image, rel)
    assert not fails, fails
    print(f"PASS: {len(DESCRIPTORS)} descriptors, {len(SLOTS)} slots, {len(THUNKS)} thunks, {len(CREATES)} "
          f"constructors, {len(TAG_TUPLES)} tag tuples, {sum(map(len, SITES.values()))} instruction sites, "
          f"{len(UNITS)} zero-sized visitors")
    for va, want in LOOPS.items():
        print(f"PASS: field loop {va:#x}: {len(want)} children: "
              + ", ".join(f"+{off:#x}:{d:#x}" for off, d in want))
    print(f"PASS: {len(GROUPS)} group visitors: lanes recovered from stack stores")
    print(f"PASS: {len(OPTIONS)} option visitors (3 dword-tag twins, 1 nonzero qword)")
    for va, (stride, voff, it) in facts["maps"].items():
        print(f"PASS: map {va:#x}: stride {stride:#x}, value +{voff:#x}, tree iterator {it:#x}, "
              f"descriptors {', '.join(hex(d) for d in MAPS[va])}")
    layouts = tree_layouts()
    for it, lay in layouts.items():
        print(f"PASS: iterator {it:#x}: parent +{lay[0]:#x}, keys +{lay[1]:#x} step {lay[7]}, values +{lay[2]:#x}"
              f" width {lay[3]:#x}, parent index +{lay[6]:#x}, length +{lay[4]:#x}, edges +{lay[5]:#x}")
    for va, (it, runs) in executed_trees().items():
        print(f"PASS: executed {va:#x} tree arm with {it:#x}: slots match the return block, {runs} in-order runs")
    for va in (FIELDS, POOL, TABLE, 0x46F4560, *GROUPS, *OPTIONS, *MAPS, *RETURNS):
        end, digest, body = image.decode(va)
        print(f"  FDE {va:#x}..{end:#x} sha256 {digest} ({len(body)} instructions)")
    texts = {"rust": RUST.read_text(), "locus": LOCUS.read_text(), "trees": TREES.read_text(),
             "ring_maps": RING_MAPS.read_text()}
    fails = implementation_checks(rows["0.8"], facts, layouts, texts["rust"], texts["locus"], texts["trees"],
                                  texts["ring_maps"])
    assert not fails, fails
    print("PASS: Rust offsets, child kinds, pool/table/user call sequences, map strides, tree layouts and "
          "child 8 wiring match the binary facts")
    caught, total = controls(image, rel, rows["0.8"], facts, layouts, texts)
    assert caught == total, f"controls {caught}/{total}"
    print(f"PASS: {caught}/{total} mutation controls rejected")
    if args.cargo:
        cmd = ["cargo", "test", "--offline", "--locked", "--manifest-path", "src/hl-node/Cargo.toml",
               "--test", "checkpoint_locus_blp", "--test", "checkpoint_locus", "--test", "checkpoint_locus_ust",
               "--test", "checkpoint_locus_uac", "--test", "checkpoint_locus_vlt", "--test",
               "checkpoint_locus_uar", "--test", "checkpoint_locus_msc", "--test", "checkpoint_root"]
        env.setdefault("CARGO_TARGET_DIR", str(ROOT / "work/target"))
        run = subprocess.run(cmd, cwd=ROOT, env=env)
        assert run.returncode == 0, "cargo tests"
        print("PASS: hl-node checkpoint_locus_blp, checkpoint_locus, checkpoint_locus_ust, checkpoint_locus_uac, "
              "checkpoint_locus_vlt, checkpoint_locus_uar, checkpoint_locus_msc and checkpoint_root tests")


if __name__ == "__main__":
    main()
